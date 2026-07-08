"""
Fake SSH Honeypot Server.

Uses Paramiko to create a low-interaction SSH server that accepts
any login credentials, logs them, and provides a fake shell with
basic command responses.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import paramiko

from honeypot.database import AttackDatabase
from honeypot.intel import (
    AttackClassifier,
    BehavioralFingerprinter,
    MitreAttackMapper,
    ThreatIntelligence,
)
from honeypot.ioc_geo import GeoIPService, IOCExtractor
from honeypot.log import log_attack, log_event
from honeypot.session_recorder import SessionManager, SessionRecorder
from honeypot.streaming import EventStream
from honeypot.virtual_fs import AdvancedShell

_logger = logging.getLogger("honeypot.ssh")


class HoneypotSSHServer(paramiko.ServerInterface):
    """Paramiko ServerInterface that accepts all authentication attempts.

    Every login is accepted and logged. Provides a fake shell environment
    with simulated command responses.
    """

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.event = threading.Event()
        self.auth_username: str = ""
        self.auth_password: str = ""

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.common.OPEN_SUCCEEDED
        return paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        self.auth_username = username
        self.auth_password = password
        log_event(
            f"SSH auth attempt: {username}:{password} [session={self.session_id}]",
            level="WARNING",
        )
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        log_event(
            f"SSH public key attempt from {username} [session={self.session_id}]",
            level="WARNING",
        )
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        self.event.set()
        return True

    def check_channel_pty_request(
        self, channel: paramiko.Channel, term: str, width: int, height: int,
        pixelwidth: int, pixelheight: int, modes: bytes
    ) -> bool:
        return True

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        return False


def _generate_host_key(key_path: Path) -> paramiko.RSAKey:
    """Generate an RSA host key if one doesn't exist.

    Args:
        key_path: Path to the host key file.

    Returns:
        The RSAKey object.
    """
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        return paramiko.RSAKey(filename=str(key_path))

    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(key_path))
    log_event(f"Generated SSH host key: {key_path}")
    return key


class SSHService:
    """Manages the SSH honeypot server in a background thread.

    Attributes:
        host: Interface to bind to.
        port: Port to listen on.
        host_key_path: Path to the RSA host key.
        database: AttackDatabase instance for recording attacks.
        session_manager: Optional SessionManager for session recording.
        classifier: Optional AttackClassifier instance.
        mitre_mapper: Optional MitreAttackMapper instance.
        threat_intel: Optional ThreatIntelligence instance.
        ioc_extractor: Optional IOCExtractor instance.
        geoip: Optional GeoIPService instance.
        event_stream: Optional EventStream instance.
        config: Optional configuration dict.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2222,
        host_key_path: Optional[Path] = None,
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
        config: Optional[dict] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.host_key_path = host_key_path or Path("data/host_rsa_key")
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
        self.config = config or {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._server_socket: Optional[socket.socket] = None
        self._client_threads: list[threading.Thread] = []

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        """Start the SSH honeypot server in a background thread."""
        if self._running:
            log_event("SSH server is already running", level="WARNING")
            return

        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log_event(f"SSH honeypot starting on {self.host}:{self.port}")

    def stop(self) -> None:
        """Stop the SSH honeypot server."""
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass
        log_event("SSH honeypot stopped")

    def _serve(self) -> None:
        host_key = _generate_host_key(self.host_key_path)

        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._server_socket.bind((self.host, self.port))
            self._server_socket.listen(5)
        except OSError as e:
            log_event(f"Failed to bind SSH server on {self.host}:{self.port}: {e}", level="ERROR")
            self._running = False
            return

        log_event(f"SSH honeypot listening on {self.host}:{self.port}")
        self._server_socket.settimeout(1.0)

        while self._running:
            try:
                client_socket, addr = self._server_socket.accept()
                t = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, addr, host_key),
                    daemon=True,
                )
                t.start()
                self._client_threads.append(t)
            except socket.timeout:
                continue
            except OSError:
                if self._running:
                    log_event("SSH server socket error", level="ERROR")
                break

    def _handle_client(
        self, client_socket: socket.socket, addr: tuple[str, int], host_key: paramiko.RSAKey
    ) -> None:
        src_ip, src_port = addr
        session_id = str(uuid.uuid4())[:8]

        log_event(f"SSH connection from {src_ip}:{src_port} [session={session_id}]")

        transport = paramiko.Transport(client_socket)
        transport.add_server_key(host_key)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"

        server = HoneypotSSHServer(session_id)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException:
            log_event(f"SSH handshake failed from {src_ip}:{src_port}", level="WARNING")
            client_socket.close()
            return

        channel = transport.accept(30)
        if channel is None:
            client_socket.close()
            return

        session_start = time.time()

        # Record the auth attempt immediately (channel opened)
        username = transport.get_username() or server.auth_username or "unknown"
        password = server.auth_password

        attack_id = None
        if self.database:
            attack_id = self.database.insert_attack(
                service="SSH",
                session_id=session_id,
                src_ip=src_ip,
                src_port=src_port,
                username=username,
                password=password,
                payload="",
            )

        log_attack(
            service="SSH",
            session_id=session_id,
            src_ip=src_ip,
            src_port=src_port,
            username=username,
            password=password,
        )

        # Wait for shell request (clients using exec_command won't trigger this)
        server.event.wait(timeout=10)
        if not server.event.is_set():
            transport.close()
            return

        # ------------------------------------------------------------------
        # Intelligence module setup
        # ------------------------------------------------------------------
        recorder: Optional[SessionRecorder] = None
        shell: Optional[AdvancedShell] = None
        classifier: Optional[AttackClassifier] = None
        mitre_mapper: Optional[MitreAttackMapper] = None
        threat_intel: Optional[ThreatIntelligence] = None
        ioc_extractor: Optional[IOCExtractor] = None
        geoip: Optional[GeoIPService] = None
        fingerprinter: Optional[BehavioralFingerprinter] = None

        try:
            session_manager = self.session_manager or SessionManager(db=self.database)
            recorder = session_manager.get_or_create(session_id)
            recorder.record_login(username, password, success=True, service="SSH")
        except Exception:
            _logger.exception("Failed to setup session recorder")

        try:
            shell = AdvancedShell(
                username=username,
                session_id=session_id,
                database=self.database,
            )
        except Exception:
            _logger.exception("Failed to create AdvancedShell")

        try:
            classifier = self.classifier or AttackClassifier()
            mitre_mapper = self.mitre_mapper or MitreAttackMapper()
            threat_intel = self.threat_intel or ThreatIntelligence()
            ioc_extractor = self.ioc_extractor or IOCExtractor()
            geoip = self.geoip or GeoIPService()
            fingerprinter = BehavioralFingerprinter()
        except Exception:
            _logger.exception("Failed to setup intelligence modules")

        _command_events: list[dict] = []

        # ------------------------------------------------------------------
        # Publish connection event
        # ------------------------------------------------------------------
        try:
            if self.event_stream:
                self.event_stream.publish("connections", {
                    "type": "connection",
                    "session_id": session_id,
                    "source": "SSH",
                    "data": {
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "username": username,
                        "service": "SSH",
                    },
                })
        except Exception:
            pass

        # ------------------------------------------------------------------
        # Send login banner
        # ------------------------------------------------------------------
        is_secret = (self.secret_username and self.secret_password
                     and username == self.secret_username and password == self.secret_password)
        if is_secret:
            channel.send(
                "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-86-generic x86_64)\r\n"
                "\r\n"
                "  *** BACKDOOR ACCESS GRANTED ***\r\n"
                "  All other login attempts have been logged.\r\n"
                "\r\n"
            )
        else:
            try:
                banner = shell.get_banner() if shell else ""
                if banner:
                    channel.send(banner + "\r\n")
                else:
                    channel.send(
                        "Welcome to Ubuntu 22.04.3 LTS "
                        "(GNU/Linux 5.15.0-86-generic x86_64)\r\n\r\n"
                    )
            except Exception:
                channel.send(
                    "Welcome to Ubuntu 22.04.3 LTS "
                    "(GNU/Linux 5.15.0-86-generic x86_64)\r\n\r\n"
                )
        channel.send(f"{username}@honeypot:~$ ")

        # ------------------------------------------------------------------
        # Interactive shell loop
        # ------------------------------------------------------------------
        try:
            while self._running:
                command = channel.recv(1024).decode("utf-8", errors="replace").strip()
                if not command:
                    break

                log_attack(
                    service="SSH",
                    session_id=session_id,
                    src_ip=src_ip,
                    src_port=src_port,
                    username=username,
                    payload=command,
                )

                if command.lower() in ("exit", "quit", "logout"):
                    channel.send("logout\r\n")
                    break

                start_time = time.time()
                output = shell.execute(command) if shell else f"bash: {command}: command not found\n"
                duration = time.time() - start_time

                # ------------------------------------------------------------------
                # Intelligence pipeline (all calls wrapped in try/except)
                # ------------------------------------------------------------------
                try:
                    if self.event_stream:
                        self.event_stream.publish("commands", {
                            "type": "command",
                            "session_id": session_id,
                            "source": "SSH",
                            "data": {
                                "command": command,
                                "output": output,
                                "username": username,
                                "src_ip": src_ip,
                            },
                        })

                    classification = None
                    if classifier:
                        classification = classifier.classify_command(command)

                    iocs = None
                    if ioc_extractor:
                        iocs = ioc_extractor.extract_from_command(command)

                    ttps = None
                    if mitre_mapper:
                        ttps = mitre_mapper.map_from_command(command, service="SSH")

                    threat_score = None
                    if threat_intel:
                        threat_score = threat_intel.score_attack({
                            "src_ip": src_ip,
                            "payload": command,
                            "session_id": session_id,
                            "service": "SSH",
                            "technique_id": ttps[0]["technique_id"] if ttps else "",
                        })

                    if recorder:
                        recorder.record_command(command, output=output, duration=duration)
                        if ttps:
                            for ttp in ttps:
                                recorder.record_mitre(
                                    ttp["technique_id"],
                                    ttp["technique_name"],
                                    ttp.get("confidence", 0.7),
                                )
                        if iocs:
                            for ioc in iocs:
                                recorder.record_ioc(
                                    ioc["ioc_type"],
                                    ioc["value"],
                                    ioc.get("severity", "medium"),
                                )

                    _command_events.append({
                        "command": command,
                        "timestamp": time.time(),
                        "success": True,
                    })

                    if self.database:
                        cmd_id = self.database.insert_command(
                            session_id=session_id,
                            command=command,
                            output=output,
                            duration_ms=int(duration * 1000),
                            cwd=shell.cwd if shell else "",
                        )
                        if iocs and cmd_id:
                            for ioc in iocs:
                                self.database.insert_ioc(
                                    attack_id=0,
                                    session_id=session_id,
                                    ioc_type=ioc["ioc_type"],
                                    value=ioc["value"],
                                    severity=ioc.get("severity", "medium"),
                                    context=command,
                                )
                        if ttps and cmd_id:
                            for ttp in ttps:
                                self.database.insert_mitre_ttp(
                                    attack_id=0,
                                    technique_id=ttp["technique_id"],
                                    technique_name=ttp["technique_name"],
                                    tactic=ttp.get("tactic", ""),
                                    confidence=ttp.get("confidence", 0.7),
                                )
                        if classification and cmd_id:
                            self.database.insert_classification(
                                attack_id=0,
                                classifier_type="AttackClassifier",
                                attack_type=classification["attack_type"],
                                confidence=classification.get("confidence", 0.0),
                                severity=classification.get("severity", "medium"),
                                reasoning=classification.get("reasoning", ""),
                            )
                        if threat_score and cmd_id:
                            self.database.insert_threat_score(
                                attack_id=0,
                                overall_score=threat_score.overall_score,
                                severity=threat_score.severity,
                                confidence=threat_score.confidence,
                                recommendation=threat_score.recommendation,
                                factors=threat_score.factors,
                            )

                except Exception:
                    _logger.exception("Error in intelligence pipeline for command")

                channel.send(output)
                channel.send(f"{username}@honeypot:~$ ")

        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            # ------------------------------------------------------------------
            # Session cleanup
            # ------------------------------------------------------------------
            try:
                if recorder:
                    recorder.close()
                    recorder.save()
            except Exception:
                pass

            try:
                if fingerprinter and _command_events:
                    fingerprint = fingerprinter.analyze_session(session_id, _command_events)
                    if self.database:
                        self.database.insert_fingerprint(
                            session_id=session_id,
                            fingerprint_id=fingerprint.get("fingerprint_id", ""),
                            fingerprint_json=json.dumps(fingerprint, default=str),
                            skill_level=fingerprint.get("skill_level", "unknown"),
                            automation_score=fingerprint.get("automation_score", 0.0),
                        )
            except Exception:
                pass

            try:
                if self.event_stream:
                    self.event_stream.publish("connections", {
                        "type": "disconnect",
                        "session_id": session_id,
                        "source": "SSH",
                        "data": {
                            "src_ip": src_ip,
                            "src_port": src_port,
                            "username": username,
                            "service": "SSH",
                            "duration": time.time() - session_start,
                        },
                    })
            except Exception:
                pass

            transport.close()
            client_socket.close()
            log_event(f"SSH session closed: {src_ip}:{src_port} [session={session_id}]")
