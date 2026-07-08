from __future__ import annotations

import json
import logging
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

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

_logger = logging.getLogger("honeypot.telnet")


class TelnetHoneypotHandler:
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
        self.config = config or {}
        self.session_id = str(uuid.uuid4())[:8]
        self.username = ""
        self.password = ""
        self.buffer = b""

    def send(self, text: str) -> None:
        try:
            self.sock.sendall(text.encode("utf-8", errors="replace"))
        except OSError:
            pass

    def read_line(self) -> str:
        while True:
            data = self.sock.recv(1)
            if not data:
                return ""
            self.buffer += data
            if data in (b"\n", b"\r"):
                line = self.buffer.decode("utf-8", errors="replace").strip()
                self.buffer = b""
                return line

    @staticmethod
    def _to_telnet(text: str) -> str:
        """Convert ``\\n`` line endings to ``\\r\\n`` for telnet protocol."""
        return text.replace("\n", "\r\n")

    def handle(self) -> None:
        src_ip, src_port = self.addr
        session_start = time.time()
        log_event(
            f"Telnet connection from {src_ip}:{src_port} [session={self.session_id}]"
        )

        self.send(
            "\r\nUbuntu 22.04.3 LTS (GNU/Linux 5.15.0-86-generic x86_64)\r\n"
        )
        self.send("honeypot login: ")

        self.username = self.read_line()
        self.send("Password: ")
        self.password = self.read_line()

        log_attack(
            service="TELNET",
            session_id=self.session_id,
            src_ip=src_ip,
            src_port=src_port,
            username=self.username,
            password=self.password,
        )
        attack_id = None
        if self.database:
            attack_id = self.database.insert_attack(
                service="TELNET",
                session_id=self.session_id,
                src_ip=src_ip,
                src_port=src_port,
                username=self.username,
                password=self.password,
                payload="",
            )

        is_secret = (
            self.secret_username
            and self.secret_password
            and self.username == self.secret_username
            and self.password == self.secret_password
        )
        if is_secret:
            self.send("\r\n\r\n*** BACKDOOR ACCESS GRANTED ***\r\n")
        else:
            self.send("\r\n\r\nLogin incorrect\r\n")
            self.sock.close()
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
            session_manager = self.session_manager or SessionManager(
                db=self.database
            )
            recorder = session_manager.get_or_create(self.session_id)
            recorder.record_login(
                self.username, self.password, success=True, service="TELNET"
            )
            if self.database:
                self.database.insert_session(
                    {
                        "id": self.session_id,
                        "service": "TELNET",
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "username": self.username,
                        "start_time": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                        ),
                        "status": "active",
                    }
                )
        except Exception:
            _logger.exception("Failed to setup session recorder")

        try:
            shell = AdvancedShell(
                username=self.username,
                session_id=self.session_id,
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
                self.event_stream.publish(
                    "connections",
                    {
                        "type": "connection",
                        "session_id": self.session_id,
                        "source": "TELNET",
                        "data": {
                            "src_ip": src_ip,
                            "src_port": src_port,
                            "username": self.username,
                            "service": "TELNET",
                        },
                    },
                )
        except Exception:
            pass

        # ------------------------------------------------------------------
        # Send login banner from AdvancedShell
        # ------------------------------------------------------------------
        try:
            banner = shell.get_banner() if shell else ""
            if banner:
                self.send(self._to_telnet(banner))
            else:
                self.send(
                    "\r\n"
                    "Last login: Wed Jul  8 20:00:00 2026 from 10.0.0.1\r\n"
                )
        except Exception:
            self.send(
                "\r\n"
                "Last login: Wed Jul  8 20:00:00 2026 from 10.0.0.1\r\n"
            )

        # ------------------------------------------------------------------
        # Interactive shell loop
        # ------------------------------------------------------------------
        try:
            while True:
                try:
                    prompt = shell.get_prompt() if shell else f"{self.username}@honeypot:# "
                    self.send(self._to_telnet(prompt))
                except Exception:
                    self.send(f"{self.username}@honeypot:# ")

                cmd = self.read_line()
                if not cmd:
                    break

                cmd_lower = cmd.strip().lower()
                if cmd_lower in ("exit", "quit", "logout"):
                    self.send("logout\r\n")
                    break

                start_time = time.time()
                try:
                    output = shell.execute(cmd) if shell else f"bash: {cmd}: command not found\n"
                except Exception:
                    output = f"bash: {cmd}: command not found\n"
                duration = time.time() - start_time

                # ------------------------------------------------------------------
                # Intelligence pipeline (all calls wrapped in try/except)
                # ------------------------------------------------------------------
                try:
                    if self.event_stream:
                        self.event_stream.publish(
                            "commands",
                            {
                                "type": "command",
                                "session_id": self.session_id,
                                "source": "TELNET",
                                "data": {
                                    "command": cmd,
                                    "output": output,
                                    "username": self.username,
                                    "src_ip": src_ip,
                                },
                            },
                        )

                    classification = None
                    if classifier:
                        classification = classifier.classify_command(cmd)

                    iocs = None
                    if ioc_extractor:
                        iocs = ioc_extractor.extract_from_command(cmd)

                    ttps = None
                    if mitre_mapper:
                        ttps = mitre_mapper.map_from_command(
                            cmd, service="TELNET"
                        )

                    threat_score = None
                    if threat_intel:
                        threat_score = threat_intel.score_attack(
                            {
                                "src_ip": src_ip,
                                "payload": cmd,
                                "session_id": self.session_id,
                                "service": "TELNET",
                                "technique_id": ttps[0]["technique_id"]
                                if ttps
                                else "",
                            }
                        )

                    if recorder:
                        recorder.record_command(
                            cmd, output=output, duration=duration
                        )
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

                    _command_events.append(
                        {
                            "command": cmd,
                            "timestamp": time.time(),
                            "success": True,
                        }
                    )

                    if self.database:
                        self.database.update_session(
                            self.session_id,
                            command_count=len(_command_events),
                        )

                        cmd_id = self.database.insert_command(
                            session_id=self.session_id,
                            command=cmd,
                            output=output,
                            duration_ms=int(duration * 1000),
                            cwd=shell.cwd if shell else "",
                        )

                        if iocs and cmd_id:
                            for ioc in iocs:
                                self.database.insert_ioc(
                                    attack_id=0,
                                    session_id=self.session_id,
                                    ioc_type=ioc["ioc_type"],
                                    value=ioc["value"],
                                    severity=ioc.get("severity", "medium"),
                                    context=cmd,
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
                    _logger.exception(
                        "Error in intelligence pipeline for command"
                    )

                self.send(self._to_telnet(output))

        except (OSError, ConnectionResetError):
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
                    fingerprint = fingerprinter.analyze_session(
                        self.session_id, _command_events
                    )
                    if self.database:
                        self.database.insert_fingerprint(
                            session_id=self.session_id,
                            fingerprint_id=fingerprint.get("fingerprint_id", ""),
                            fingerprint_json=json.dumps(
                                fingerprint, default=str
                            ),
                            skill_level=fingerprint.get("skill_level", "unknown"),
                            automation_score=fingerprint.get(
                                "automation_score", 0.0
                            ),
                        )
            except Exception:
                pass

            try:
                if self.database:
                    self.database.update_session(
                        self.session_id,
                        end_time=time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                        ),
                        duration=time.time()
                        - (
                            _command_events[0]["timestamp"]
                            if _command_events
                            else time.time()
                        ),
                        status="closed",
                    )
            except Exception:
                pass

            try:
                if self.event_stream:
                    self.event_stream.publish(
                        "connections",
                        {
                            "type": "disconnect",
                            "session_id": self.session_id,
                            "source": "TELNET",
                            "data": {
                                "src_ip": src_ip,
                                "src_port": src_port,
                                "username": self.username,
                                "service": "TELNET",
                                "duration": time.time() - session_start,
                            },
                        },
                    )
            except Exception:
                pass

            log_event(
                f"Telnet session closed: {src_ip}:{src_port} "
                f"[session={self.session_id}]"
            )
            try:
                self.sock.close()
            except OSError:
                pass


class TelnetService:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 23,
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

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            log_event("Telnet server is already running", level="WARNING")
            return
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log_event(f"Telnet honeypot starting on {self.host}:{self.port}")

    def stop(self) -> None:
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass
        log_event("Telnet honeypot stopped")

    def _serve(self) -> None:
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
        )
        try:
            self._server_socket.bind((self.host, self.port))
            self._server_socket.listen(10)
        except OSError as e:
            log_event(
                f"Failed to bind Telnet server on {self.host}:{self.port}: {e}",
                level="ERROR",
            )
            self._running = False
            return

        log_event(f"Telnet honeypot listening on {self.host}:{self.port}")
        self._server_socket.settimeout(1.0)

        while self._running:
            try:
                client, addr = self._server_socket.accept()
                t = threading.Thread(
                    target=lambda: TelnetHoneypotHandler(
                        client,
                        addr,
                        self.database,
                        self.secret_username,
                        self.secret_password,
                        session_manager=self.session_manager,
                        classifier=self.classifier,
                        mitre_mapper=self.mitre_mapper,
                        threat_intel=self.threat_intel,
                        ioc_extractor=self.ioc_extractor,
                        geoip=self.geoip,
                        event_stream=self.event_stream,
                        config=self.config,
                    ).handle(),
                    daemon=True,
                )
                t.start()
            except socket.timeout:
                continue
            except OSError:
                if self._running:
                    log_event("Telnet server socket error", level="ERROR")
                break
