from __future__ import annotations

import logging
import os
import socket
import threading
import uuid
from pathlib import Path
from typing import Any, Optional

from honeypot.database import AttackDatabase
from honeypot.log import log_attack, log_event
from honeypot.session_recorder import SessionManager, SessionRecorder
from honeypot.intel import MitreAttackMapper, AttackClassifier, ThreatIntelligence
from honeypot.ioc_geo import IOCExtractor, GeoIPService
from honeypot.streaming import EventStream
from honeypot.virtual_fs import VirtualFileSystem

_logger = logging.getLogger("honeypot.ftp")


class FTPHoneypyHandler:
    def __init__(
        self,
        client_socket: socket.socket,
        addr: tuple[str, int],
        database: Optional[AttackDatabase],
        secret_username: Optional[str] = None,
        secret_password: Optional[str] = None,
        session_manager: Optional[SessionManager] = None,
        classifier: Optional[AttackClassifier] = None,
        mitre_mapper: Optional[MitreAttackMapper] = None,
        threat_intel: Optional[ThreatIntelligence] = None,
        ioc_extractor: Optional[IOCExtractor] = None,
        geoip: Optional[GeoIPService] = None,
        event_stream: Optional[EventStream] = None,
        virtual_fs: Optional[VirtualFileSystem] = None,
        config: Optional[dict] = None,
    ) -> None:
        self.sock = client_socket
        self.addr = addr
        self.database = database
        self.secret_username = secret_username
        self.secret_password = secret_password
        self.session_manager = session_manager
        self.classifier = classifier
        self.mitre_mapper = mitre_mapper
        self.threat_intel = threat_intel
        self.ioc_extractor = ioc_extractor
        self.geoip = geoip
        self.event_stream = event_stream
        self.virtual_fs = virtual_fs or VirtualFileSystem()
        self.config = config or {}
        self.session_id = str(uuid.uuid4())[:8]
        self.username = ""
        self.password = ""
        self.authenticated = False
        self.data_port = None
        self.mode = "ascii"
        self.cwd = "/"
        self._rnfr_path = ""

    def send(self, msg: str) -> None:
        try:
            self.sock.sendall(f"{msg}\r\n".encode("utf-8", errors="replace"))
        except OSError:
            pass

    def handle(self) -> None:
        src_ip, src_port = self.addr
        log_event(f"FTP connection from {src_ip}:{src_port} [session={self.session_id}]")
        self.send("220 Honeypot FTP Server ready")

        if self.session_manager:
            self.session_manager.get_or_create(self.session_id)

        buffer = b""
        try:
            while True:
                data = self.sock.recv(1024)
                if not data:
                    break
                buffer += data
                if b"\r\n" in buffer:
                    line, buffer = buffer.split(b"\r\n", 1)
                    cmd_line = line.decode("utf-8", errors="replace").strip()
                    if cmd_line:
                        self._handle_command(cmd_line)
        except (OSError, ConnectionResetError, ConnectionAbortedError):
            pass
        finally:
            log_event(f"FTP session closed: {src_ip}:{src_port} [session={self.session_id}]")
            if self.session_manager:
                try:
                    self.session_manager.remove(self.session_id)
                except Exception:
                    pass
            try:
                self.sock.close()
            except OSError:
                pass

    def _publish_command_event(self, cmd: str, arg: str) -> None:
        if not self.event_stream:
            return
        try:
            self.event_stream.publish("commands", {
                "type": "command",
                "data": {"command": cmd, "argument": arg, "username": self.username, "session_id": self.session_id},
                "source": "ftp",
                "session_id": self.session_id,
            })
        except Exception:
            pass

    def _record_command(self, cmd: str, arg: str) -> None:
        if not self.session_manager:
            return
        try:
            recorder = self.session_manager.get_or_create(self.session_id)
            recorder.record_command(f"{cmd} {arg}".strip(), "")
            if self.ioc_extractor and arg:
                iocs = self.ioc_extractor.extract_from_text(arg)
                for ioc in iocs:
                    recorder.record_ioc(ioc.get("ioc_type", ""), ioc.get("value", ""), ioc.get("severity", "medium"))
        except Exception:
            pass

    def _handle_command(self, cmd_line: str) -> None:
        parts = cmd_line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        handler = {
            "USER": lambda a=arg: self._cmd_user(a),
            "PASS": lambda a=arg: self._cmd_pass(a),
            "SYST": lambda: self.send("215 UNIX Type: L8"),
            "PWD": lambda: self._cmd_pwd(),
            "TYPE": lambda a=arg: self._cmd_type(a),
            "PASV": lambda: self._cmd_pasv(),
            "LIST": lambda a=arg: self._cmd_list(a),
            "NLST": lambda a=arg: self._cmd_list(a),
            "CWD": lambda a=arg: self._cmd_cwd(a),
            "CDUP": lambda: self._cmd_cwd(".."),
            "SIZE": lambda a=arg: self._cmd_size(a),
            "MDTM": lambda a=arg: self._cmd_mdtm(a),
            "QUIT": lambda: self.send("221 Goodbye"),
            "HELP": lambda: self._cmd_help(),
            "FEAT": lambda: self.send("211 End"),
            "NOOP": lambda: self.send("200 NOOP ok"),
            "RETR": lambda a=arg: self._cmd_retr(a),
            "STOR": lambda a=arg: self._cmd_stor(a),
            "DELE": lambda a=arg: self._cmd_dele(a),
            "RMD": lambda a=arg: self._cmd_rmd(a),
            "MKD": lambda a=arg: self._cmd_mkd(a),
            "RNFR": lambda a=arg: self._cmd_rnfr(a),
            "RNTO": lambda a=arg: self._cmd_rnto(a),
            "PORT": lambda a=arg: self._cmd_port(a),
        }

        if not self.authenticated and cmd not in ("USER", "PASS", "QUIT", "AUTH"):
            self.send("530 Please login with USER and PASS")
            return

        self._publish_command_event(cmd, arg)
        self._record_command(cmd, arg)

        if cmd not in ("USER", "PASS"):
            try:
                if self.database:
                    self.database.insert_attack(
                        service="FTP",
                        session_id=self.session_id,
                        src_ip=self.addr[0],
                        src_port=self.addr[1],
                        username=self.username,
                        password=self.password,
                        payload=f"{cmd} {arg}",
                    )
            except Exception:
                pass

        h = handler.get(cmd)
        if h:
            h()
        else:
            self.send(f"500 Unknown command: {cmd}")

    def _cmd_help(self) -> None:
        self.send("214-The following commands are recognized:")
        self.send(" USER PASS SYST PWD TYPE PASV LIST NLST CWD CDUP")
        self.send(" SIZE MDTM QUIT HELP FEAT NOOP RETR STOR DELE RMD MKD")
        self.send("214 Help OK")

    def _cmd_user(self, arg: str) -> None:
        self.username = arg
        self.send("331 Please specify the password")

    def _cmd_pass(self, arg: str) -> None:
        self.password = arg
        self.authenticated = True

        src_ip, src_port = self.addr
        log_attack(
            service="FTP",
            session_id=self.session_id,
            src_ip=src_ip,
            src_port=src_port,
            username=self.username,
            password=self.password,
        )
        if self.database:
            self.database.insert_attack(
                service="FTP",
                session_id=self.session_id,
                src_ip=src_ip,
                src_port=src_port,
                username=self.username,
                password=self.password,
                payload="",
            )

        if self.session_manager:
            try:
                recorder = self.session_manager.get_or_create(self.session_id)
                recorder.record_login(self.username, self.password, success=True, service="FTP")
            except Exception:
                pass
            try:
                if self.classifier:
                    cls = self.classifier.classify_login(self.username, self.password, "FTP")
                    recorder.record_event("classification", cls)
            except Exception:
                pass
            try:
                if self.mitre_mapper:
                    ttps = self.mitre_mapper.map_from_login(self.username, self.password, "FTP")
                    for ttp in ttps:
                        recorder.record_mitre(ttp.get("technique_id", ""), ttp.get("technique_name", ""), ttp.get("confidence", 0.5))
            except Exception:
                pass
            try:
                if self.ioc_extractor:
                    iocs = self.ioc_extractor.extract_from_login(self.username, self.password)
                    for ioc in iocs:
                        recorder.record_ioc(ioc.get("ioc_type", ""), ioc.get("value", ""), ioc.get("severity", "medium"))
            except Exception:
                pass
            try:
                if self.threat_intel:
                    threat_score = self.threat_intel.score_attack({
                        "src_ip": src_ip,
                        "session_id": self.session_id,
                        "service": "FTP",
                        "username": self.username,
                        "password": self.password,
                    }).to_dict()
                    recorder.record_event("threat_score", threat_score)
            except Exception:
                pass
            try:
                if self.geoip:
                    geo_data = self.geoip.lookup(src_ip)
                    recorder.record_event("geoip", geo_data)
            except Exception:
                pass
            try:
                if self.event_stream:
                    self.event_stream.publish("logins", {
                        "type": "login",
                        "data": {
                            "username": self.username,
                            "password": self.password,
                            "src_ip": src_ip,
                            "session_id": self.session_id,
                            "service": "FTP",
                        },
                        "source": "ftp",
                        "session_id": self.session_id,
                    })
            except Exception:
                pass

        is_secret = (self.secret_username and self.secret_password
                     and self.username == self.secret_username
                     and self.password == self.secret_password)
        if is_secret:
            self.send("230 Backdoor access granted (all other attempts logged)")
        else:
            self.send("230 Login successful")

    def _cmd_type(self, arg: str) -> None:
        if arg.upper() == "I":
            self.mode = "binary"
            self.send("200 Switching to Binary mode")
        else:
            self.mode = "ascii"
            self.send("200 Switching to ASCII mode")

    def _cmd_port(self, arg: str) -> None:
        self.send("200 PORT command successful")
        try:
            parts = arg.split(",")
            ip = ".".join(parts[:4])
            port = int(parts[4]) * 256 + int(parts[5])
            self.data_port = (ip, port)
        except (ValueError, IndexError):
            pass

    def _cmd_pasv(self) -> None:
        self.send("227 Entering Passive Mode (127,0,0,1,0,0)")

    def _cmd_pwd(self) -> None:
        self.send(f'257 "{self.cwd}" is the current directory')

    def _resolve_virtual(self, arg: str) -> str:
        if not arg:
            return self.cwd
        if arg.startswith("/"):
            return self.virtual_fs._normalize(arg) if hasattr(self.virtual_fs, "_normalize") else arg
        return self.virtual_fs._normalize(f"{self.cwd}/{arg}") if hasattr(self.virtual_fs, "_normalize") else f"{self.cwd}/{arg}"

    def _cmd_cwd(self, arg: str) -> None:
        if not arg:
            self.send("550 No directory specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.isdir(target):
                self.cwd = target
                self.send("250 Directory successfully changed")
            else:
                self.cwd = target
                self.send("250 Directory successfully changed")
        except Exception:
            self.send("550 Failed to change directory")

    def _cmd_list(self, arg: str = "") -> None:
        self.send("150 Here comes the directory listing")
        target = self.cwd
        if arg and not arg.startswith("-"):
            target = self._resolve_virtual(arg)
        try:
            entries = self.virtual_fs.listdir(target)
            if entries:
                lines = []
                for entry in entries:
                    entry_path = f"{target}/{entry}".replace("//", "/")
                    info = self.virtual_fs.get_info(entry_path) if hasattr(self.virtual_fs, "get_info") else None
                    if info:
                        size = info.get("size", 0)
                        modified = info.get("modified", "")
                        perms = info.get("perms", "-rw-r--r--")
                        lines.append(f"{perms} 1 ftp ftp {size:8d} {modified[:10] if len(modified) > 10 else 'Jan 01 00:00'} {entry}")
                    else:
                        lines.append(f"-rw-r--r-- 1 ftp ftp        0 Jan 01 00:00 {entry}")
                for line in lines:
                    self.send(line)
        except Exception:
            pass
        self.send("226 Directory send OK")

    def _cmd_retr(self, arg: str) -> None:
        if not arg:
            self.send("550 No file specified")
            return
        target = self._resolve_virtual(arg)
        try:
            content = self.virtual_fs.readfile(target)
            if content is not None:
                self.send("150 Opening data connection for file download")
                encoded = content.encode("utf-8") if isinstance(content, str) else content
                self.send(f"226 Transfer complete ({len(encoded)} bytes)")
                if self.session_manager:
                    recorder = self.session_manager.get_or_create(self.session_id)
                    recorder.record_file_access(target, "read")
                    recorder.record_event("download", {"filename": arg, "source_ip": self.addr[0]})
                if self.event_stream:
                    self.event_stream.publish("downloads", {
                        "type": "download",
                        "data": {"filename": arg, "source_ip": self.addr[0], "session_id": self.session_id},
                        "source": "ftp",
                        "session_id": self.session_id,
                    })
            else:
                self.send("550 No such file")
        except Exception:
            self.send("550 Error reading file")

    def _cmd_stor(self, arg: str) -> None:
        if not arg:
            self.send("553 No file name specified")
            return
        self.send("150 Opening data connection for file upload")
        target = self._resolve_virtual(arg)
        try:
            dummy_content = f"# Fake upload content - {arg}\n# Uploaded from {self.addr[0]}\n# Session: {self.session_id}\n"
            self.virtual_fs.writefile(target, dummy_content)
            self.send("226 Transfer complete")
            if self.session_manager:
                recorder = self.session_manager.get_or_create(self.session_id)
                recorder.record_file_access(target, "write")
                recorder.record_event("upload", {"filename": arg, "size": len(dummy_content), "source_ip": self.addr[0]})
            if self.event_stream:
                self.event_stream.publish("uploads", {
                    "type": "upload",
                    "data": {"filename": arg, "size": len(dummy_content), "source_ip": self.addr[0], "session_id": self.session_id},
                    "source": "ftp",
                    "session_id": self.session_id,
                })
            if self.database:
                self.database.insert_attack(
                    service="FTP",
                    session_id=self.session_id,
                    src_ip=self.addr[0],
                    src_port=self.addr[1],
                    username=self.username,
                    password=self.password,
                    payload=f"STOR {arg}",
                )
        except Exception:
            self.send("452 Error writing file")

    def _cmd_size(self, arg: str) -> None:
        if not arg:
            self.send("550 No file specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.isfile(target):
                content = self.virtual_fs.readfile(target)
                size = len(content.encode("utf-8")) if content else 0
                self.send(f"213 {size}")
            else:
                self.send("550 Could not get file size")
        except Exception:
            self.send("550 Could not get file size")

    def _cmd_mdtm(self, arg: str) -> None:
        if not arg:
            self.send("550 No file specified")
            return
        target = self._resolve_virtual(arg)
        try:
            info = self.virtual_fs.get_info(target) if hasattr(self.virtual_fs, "get_info") else None
            if info:
                modified = info.get("modified", "")
                dt = modified[:19].replace("-", "").replace(":", "").replace("T", "")
                if len(dt) >= 14:
                    self.send(f"213 {dt}")
                else:
                    self.send("213 20260101000000")
            else:
                self.send("550 Could not get file modification time")
        except Exception:
            self.send("550 Could not get file modification time")

    def _cmd_dele(self, arg: str) -> None:
        if not arg:
            self.send("550 No file specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.rm(target):
                self.send("250 File deleted successfully")
                if self.session_manager:
                    recorder = self.session_manager.get_or_create(self.session_id)
                    recorder.record_file_access(target, "delete")
                if self.event_stream:
                    self.event_stream.publish("alerts", {
                        "type": "file_delete",
                        "data": {"path": target, "session_id": self.session_id},
                        "source": "ftp",
                        "session_id": self.session_id,
                    })
            else:
                self.send("550 Permission denied")
        except Exception:
            self.send("550 Permission denied")

    def _cmd_mkd(self, arg: str) -> None:
        if not arg:
            self.send("550 No directory name specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.mkdir(target):
                self.send(f'257 "{arg}" directory created')
                if self.session_manager:
                    recorder = self.session_manager.get_or_create(self.session_id)
                    recorder.record_file_access(target, "mkdir")
            else:
                self.send("550 Permission denied")
        except Exception:
            self.send("550 Permission denied")

    def _cmd_rmd(self, arg: str) -> None:
        if not arg:
            self.send("550 No directory name specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.rm(target, recursive=True):
                self.send(f'250 "{arg}" directory removed')
                if self.session_manager:
                    recorder = self.session_manager.get_or_create(self.session_id)
                    recorder.record_file_access(target, "rmdir")
            else:
                self.send("550 Permission denied")
        except Exception:
            self.send("550 Permission denied")

    def _cmd_rnfr(self, arg: str) -> None:
        if not arg:
            self.send("550 No file specified")
            return
        target = self._resolve_virtual(arg)
        if self.virtual_fs.exists(target):
            self._rnfr_path = target
            self.send("350 Ready for destination name")
        else:
            self.send("550 No such file or directory")

    def _cmd_rnto(self, arg: str) -> None:
        if not self._rnfr_path:
            self.send("550 RNFR required first")
            return
        if not arg:
            self.send("550 No destination specified")
            return
        target = self._resolve_virtual(arg)
        try:
            if self.virtual_fs.mv(self._rnfr_path, target):
                self.send("250 Rename successful")
                if self.session_manager:
                    recorder = self.session_manager.get_or_create(self.session_id)
                    recorder.record_file_access(f"{self._rnfr_path} -> {target}", "rename")
            else:
                self.send("550 Rename failed")
        except Exception:
            self.send("550 Rename failed")
        finally:
            self._rnfr_path = ""


class FTPService:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 21,
        database: Optional[AttackDatabase] = None,
        secret_username: Optional[str] = None,
        secret_password: Optional[str] = None,
        session_manager: Optional[SessionManager] = None,
        classifier: Optional[AttackClassifier] = None,
        mitre_mapper: Optional[MitreAttackMapper] = None,
        threat_intel: Optional[ThreatIntelligence] = None,
        ioc_extractor: Optional[IOCExtractor] = None,
        geoip: Optional[GeoIPService] = None,
        event_stream: Optional[EventStream] = None,
        virtual_fs: Optional[VirtualFileSystem] = None,
        config: Optional[dict] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.database = database
        self.secret_username = secret_username
        self.secret_password = secret_password
        self.session_manager = session_manager or (SessionManager(database) if database else SessionManager())
        self.classifier = classifier or AttackClassifier()
        self.mitre_mapper = mitre_mapper or MitreAttackMapper()
        self.threat_intel = threat_intel or ThreatIntelligence()
        self.ioc_extractor = ioc_extractor or IOCExtractor()
        self.geoip = geoip or GeoIPService()
        self.event_stream = event_stream or EventStream()
        self.virtual_fs = virtual_fs or VirtualFileSystem()
        self.config = config or {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._server_socket: Optional[socket.socket] = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            log_event("FTP server is already running", level="WARNING")
            return
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log_event(f"FTP honeypot starting on {self.host}:{self.port}")

    def stop(self) -> None:
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass
        log_event("FTP honeypot stopped")

    def _serve(self) -> None:
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._server_socket.bind((self.host, self.port))
            self._server_socket.listen(10)
        except OSError as e:
            log_event(f"Failed to bind FTP server on {self.host}:{self.port}: {e}", level="ERROR")
            self._running = False
            return

        log_event(f"FTP honeypot listening on {self.host}:{self.port}")
        self._server_socket.settimeout(1.0)

        while self._running:
            try:
                client, addr = self._server_socket.accept()
                t = threading.Thread(
                    target=lambda: FTPHoneypyHandler(
                        client, addr, self.database,
                        self.secret_username, self.secret_password,
                        self.session_manager, self.classifier,
                        self.mitre_mapper, self.threat_intel,
                        self.ioc_extractor, self.geoip,
                        self.event_stream, self.virtual_fs, self.config,
                    ).handle(),
                    daemon=True,
                )
                t.start()
            except socket.timeout:
                continue
            except OSError:
                if self._running:
                    log_event("FTP server socket error", level="ERROR")
                break
