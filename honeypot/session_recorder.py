"""
Session Recording & Replay for the Honeypot.

Provides SessionRecorder for capturing every attacker action during a
session and SessionManager for orchestrating multiple concurrent sessions.
Supports replay as plain text, HTML (with typing animation), and Markdown.
"""

from __future__ import annotations

import datetime
import json
import uuid
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence


class SessionRecorder:
    """Records every event that occurs during a honeypot session.

    Events are stored in chronological order and can be replayed in
    multiple formats (text, HTML with typewriter effect, Markdown).

    Attributes:
        session_id: Unique session identifier.
        db: Optional database handle for persisting events.
        config: Optional configuration dict.
    """

    def __init__(
        self,
        session_id: str,
        db: Any = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.session_id = session_id
        self.db = db
        self.config = config or {}

        self._events: List[Dict[str, Any]] = []
        self._start_time: datetime.datetime = datetime.datetime.now(datetime.timezone.utc)
        self._end_time: Optional[datetime.datetime] = None
        self._iocs: List[Dict[str, Any]] = []
        self._mitre_ttps: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------

    def record_event(
        self,
        event_type: str,
        data: Dict[str, Any],
        timestamp: Optional[datetime.datetime] = None,
    ) -> None:
        """Record an arbitrary event.

        Args:
            event_type: Category (``login``, ``command``, ``http_req``,
                        ``response``, ``alert``, ``download``, ``upload``,
                        ``file_access``, etc.).
            data: Event-specific payload dict.
            timestamp: Event time (defaults to now).
        """
        self._events.append({
            "timestamp": (timestamp or datetime.datetime.now(datetime.timezone.utc)).isoformat(),
            "type": event_type,
            "data": data,
        })

    def record_command(self, command: str, output: str, duration: float = 0.0) -> None:
        """Record a command execution event.

        Args:
            command: The command string that was executed.
            output: The shell output produced.
            duration: How long the command took in seconds.
        """
        self.record_event("command", {
            "command": command,
            "output": output,
            "duration": duration,
        })

    def record_login(
        self,
        username: str,
        password: str,
        success: bool = True,
        service: str = "SSH",
    ) -> None:
        """Record a login attempt.

        Args:
            username: Attempted username.
            password: Attempted password.
            success: Whether the login succeeded.
            service: The service name (``SSH``, ``TELNET``, ``FTP``, etc.).
        """
        self.record_event("login", {
            "username": username,
            "password": password,
            "success": success,
            "service": service,
        })

    def record_http(
        self,
        method: str,
        path: str,
        data: str = "",
        response_code: int = 200,
    ) -> None:
        """Record an HTTP request/response event.

        Args:
            method: HTTP method (GET, POST, etc.).
            path: Request path.
            data: Request body or parameters.
            response_code: HTTP response status code.
        """
        self.record_event("http_req", {
            "method": method.upper(),
            "path": path,
            "data": data,
            "response_code": response_code,
        })

    def record_download(self, filename: str, source_ip: str) -> None:
        """Record a file download event.

        Args:
            filename: Name of the downloaded file.
            source_ip: IP address of the downloader.
        """
        self.record_event("download", {
            "filename": filename,
            "source_ip": source_ip,
        })

    def record_upload(self, filename: str, sha256: str, size: int) -> None:
        """Record a file upload event.

        Args:
            filename: Name of the uploaded file.
            sha256: SHA-256 hash of the file content.
            size: File size in bytes.
        """
        self.record_event("upload", {
            "filename": filename,
            "sha256": sha256,
            "size": size,
        })

    def record_file_access(self, path: str, action: str) -> None:
        """Record a file access event.

        Args:
            path: Virtual or real path of the file.
            action: Action performed (``read``, ``write``, ``delete``, etc.).
        """
        self.record_event("file_access", {
            "path": path,
            "action": action,
        })

    def record_mitre(self, technique_id: str, technique_name: str, confidence: float = 0.5) -> None:
        """Record a MITRE ATT&CK technique observation.

        Args:
            technique_id: MITRE technique ID (e.g. ``T1059``).
            technique_name: Human-readable technique name.
            confidence: Confidence score 0.0–1.0.
        """
        entry = {
            "technique_id": technique_id,
            "technique_name": technique_name,
            "confidence": min(max(confidence, 0.0), 1.0),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        self._mitre_ttps.append(entry)
        self.record_event("mitre_ttp", entry)

    def record_ioc(self, ioc_type: str, value: str, severity: str = "medium") -> None:
        """Record an Indicator of Compromise (IoC).

        Args:
            ioc_type: Type (``ip``, ``domain``, ``hash``, ``url``, etc.).
            value: The indicator value.
            severity: ``low``, ``medium``, ``high``, or ``critical``.
        """
        entry = {
            "ioc_type": ioc_type,
            "value": value,
            "severity": severity,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        self._iocs.append(entry)
        self.record_event("ioc", entry)

    def close(self) -> None:
        """Mark the session as ended."""
        self._end_time = datetime.datetime.now(datetime.timezone.utc)

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    def get_events(self) -> List[Dict[str, Any]]:
        """Return all recorded events.

        Returns:
            List of event dicts in recording order.
        """
        return self._events.copy()

    def get_timeline(self) -> List[Dict[str, Any]]:
        """Return events sorted chronologically.

        Returns:
            List of event dicts sorted by timestamp.
        """
        return sorted(self._events, key=lambda e: e["timestamp"])

    def get_duration(self) -> float:
        """Return the session duration in seconds.

        Returns:
            Seconds between start and end (or now if still active).
        """
        end = self._end_time or datetime.datetime.now(datetime.timezone.utc)
        return (end - self._start_time).total_seconds()

    def get_typedelay_avg(self) -> float:
        """Return the average time between command events.

        Returns:
            Average delay in seconds, or 0.0 if fewer than 2 commands.
        """
        cmd_events = [
            e for e in self._events
            if e["type"] == "command"
        ]
        if len(cmd_events) < 2:
            return 0.0
        times: List[datetime.datetime] = []
        for e in cmd_events:
            try:
                times.append(datetime.datetime.fromisoformat(e["timestamp"]))
            except (ValueError, TypeError):
                continue
        if len(times) < 2:
            return 0.0
        deltas = [
            (times[i + 1] - times[i]).total_seconds()
            for i in range(len(times) - 1)
        ]
        return sum(deltas) / len(deltas) if deltas else 0.0

    def get_command_count(self) -> int:
        """Return the total number of command events."""
        return sum(1 for e in self._events if e["type"] == "command")

    def save(self) -> None:
        """Persist all events to the database.

        The database object must provide an ``insert_attack`` method or
        equivalent. If no database is configured this is a no-op.
        """
        if self.db is None:
            return
        try:
            for event in self._events:
                self.db.insert_attack(
                    service="SESSION",
                    session_id=self.session_id,
                    src_ip="",
                    src_port=0,
                    payload=json.dumps(event, default=str)[:1000],
                )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Replay generators
    # ------------------------------------------------------------------

    def replay_text(self) -> str:
        """Generate a terminal replay as plain text.

        Returns:
            A human-readable transcript of the session.
        """
        lines = [
            "=" * 60,
            f"  SESSION REPLAY — {self.session_id}",
            f"  Started: {self._start_time.isoformat()}",
            f"  Duration: {self.get_duration():.1f}s",
            f"  Commands: {self.get_command_count()}",
            "=" * 60,
            "",
        ]
        for event in self.get_timeline():
            ts = event["timestamp"]
            etype = event["type"]
            data = event["data"]

            if etype == "login":
                lines.append(
                    f"[{ts}] LOGIN  user={data.get('username', '?')} "
                    f"pass={data.get('password', '?')} "
                    f"success={data.get('success', True)} "
                    f"service={data.get('service', '?')}"
                )
            elif etype == "command":
                lines.append(f"[{ts}] $ {data.get('command', '')}")
                output = data.get("output", "")
                if output:
                    for line in output.rstrip("\n").split("\n"):
                        lines.append(f"  | {line}")
            elif etype == "http_req":
                lines.append(
                    f"[{ts}] HTTP {data.get('method', '?')} "
                    f"{data.get('path', '?')} -> {data.get('response_code', '?')}"
                )
            elif etype == "file_access":
                lines.append(
                    f"[{ts}] FILE {data.get('action', '?')} "
                    f"{data.get('path', '?')}"
                )
            elif etype == "download":
                lines.append(
                    f"[{ts}] DOWNLOAD {data.get('filename', '?')} "
                    f"from {data.get('source_ip', '?')}"
                )
            elif etype == "upload":
                lines.append(
                    f"[{ts}] UPLOAD {data.get('filename', '?')} "
                    f"({data.get('size', 0)} bytes) "
                    f"sha256={data.get('sha256', '?')}"
                )
            elif etype == "alert":
                lines.append(f"[{ts}] ALERT {data.get('message', '')}")
            elif etype == "mitre_ttp":
                lines.append(
                    f"[{ts}] MITRE {data.get('technique_id', '?')} — "
                    f"{data.get('technique_name', '?')} "
                    f"(confidence: {data.get('confidence', 0.0):.2f})"
                )
            elif etype == "ioc":
                lines.append(
                    f"[{ts}] IOC [{data.get('severity', 'medium').upper()}] "
                    f"{data.get('ioc_type', '?')}: {data.get('value', '?')}"
                )
            else:
                lines.append(f"[{ts}] {etype}: {json.dumps(data, default=str)}")

        lines.append("")
        lines.append("=" * 60)
        lines.append("  END OF REPLAY")
        lines.append("=" * 60)
        return "\n".join(lines)

    def replay_html(self) -> str:
        """Generate an HTML terminal replay with typing animation.

        Returns:
            A complete HTML document with embedded CSS/JS for a
            green-on-black terminal typewriter effect.
        """
        timeline_events = self.get_timeline()
        event_blocks: List[str] = []

        for event in timeline_events:
            ts = event["timestamp"]
            etype = event["type"]
            data = event["data"]
            block_id = f"evt-{uuid.uuid4().hex[:8]}"

            if etype == "login":
                html = (
                    f'<div class="event login">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label label-auth">LOGIN</span> '
                    f'user=<span class="highlight">{self._h(data.get("username", "?"))}</span> '
                    f'service={self._h(data.get("service", "?"))} '
                    f'<span class="{"success" if data.get("success", True) else "fail"}">'
                    f'{"SUCCESS" if data.get("success", True) else "FAILED"}'
                    f'</span>'
                    f'</div>'
                )
            elif etype == "command":
                cmd = self._h(data.get("command", ""))
                output = self._h(data.get("output", ""))
                html = (
                    f'<div class="event cmd">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="prompt">$</span> '
                    f'<span class="command">{cmd}</span>'
                    f'</div>'
                )
                if output:
                    html += (
                        f'<div class="event cmd-output">'
                        f'<pre class="output">{output}</pre>'
                        f'</div>'
                    )
            elif etype == "http_req":
                html = (
                    f'<div class="event http">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label label-http">HTTP</span> '
                    f'{self._h(data.get("method", "?"))} '
                    f'{self._h(data.get("path", "?"))} '
                    f'<span class="code">[{data.get("response_code", "?")}]</span>'
                    f'</div>'
                )
            elif etype == "alert":
                html = (
                    f'<div class="event alert">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label label-alert">ALERT</span> '
                    f'{self._h(data.get("message", ""))}'
                    f'</div>'
                )
            elif etype == "mitre_ttp":
                html = (
                    f'<div class="event mitre">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label label-mitre">MITRE</span> '
                    f'<a href="https://attack.mitre.org/techniques/{self._h(data.get("technique_id", ""))}/" '
                    f'target="_blank" class="mitre-link">'
                    f'{self._h(data.get("technique_id", "?"))}</a> — '
                    f'{self._h(data.get("technique_name", ""))} '
                    f'<span class="conf">conf:{float(data.get("confidence", 0)):.2f}</span>'
                    f'</div>'
                )
            elif etype == "ioc":
                sev = data.get("severity", "medium")
                sev_class = f"sev-{sev}"
                html = (
                    f'<div class="event ioc {sev_class}">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label label-ioc">IOC</span> '
                    f'[{sev.upper()}] '
                    f'{self._h(data.get("ioc_type", "?"))}: '
                    f'<span class="ioc-value">{self._h(data.get("value", "?"))}</span>'
                    f'</div>'
                )
            else:
                html = (
                    f'<div class="event generic">'
                    f'<span class="ts">[{ts}]</span> '
                    f'<span class="label">{etype}</span> '
                    f'{self._h(json.dumps(data, default=str)[:200])}'
                    f'</div>'
                )

            # Wrap in typing animation container
            event_blocks.append(
                f'<div id="{block_id}" class="event-block">{html}</div>'
            )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Session Replay — {self._h(self.session_id)}</title>
<style>
  {{{{STYLE_PLACEHOLDER}}}}
</style>
</head>
<body>
<div id="terminal">
  <div id="terminal-header">
    <span class="title">Honeypot Session Replay</span>
    <span class="meta">Session: {self._h(self.session_id)} &mdash; {self.get_command_count()} commands &mdash; {self.get_duration():.1f}s duration</span>
  </div>
  <div id="terminal-content">
    <div class="event-block">
      <div class="event banner">
        *** SESSION REPLAY STARTED ***<br>
        Session: {self._h(self.session_id)}<br>
        Started: {self._start_time.isoformat()}<br>
        Commands: {self.get_command_count()}<br>
        Duration: {self.get_duration():.1f}s<br>
        ========================================
      </div>
    </div>
    {chr(10).join(event_blocks)}
    <div class="event-block">
      <div class="event banner end">
        ========================================<br>
        *** END OF REPLAY ***
      </div>
    </div>
  </div>
  <div id="terminal-footer">
    <span class="blink">&#9608;</span>
  </div>
</div>
<script>
  {{{{JS_PLACEHOLDER}}}}
</script>
</body>
</html>""".replace(
            "{{STYLE_PLACEHOLDER}}",
            (
                "* { margin: 0; padding: 0; box-sizing: border-box; }\n"
                "body { background: #0a0a0a; display: flex; justify-content: center; padding: 20px; font-family: 'Courier New', monospace; }\n"
                "#terminal { width: 100%; max-width: 1200px; background: #0d0d0d; border: 1px solid #1a3a1a; border-radius: 6px; overflow: hidden; box-shadow: 0 0 40px rgba(0,255,0,0.05); }\n"
                "#terminal-header { background: #111; padding: 10px 16px; border-bottom: 1px solid #1a3a1a; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }\n"
                "#terminal-header .title { color: #33ff33; font-weight: bold; font-size: 14px; }\n"
                "#terminal-header .meta { color: #558855; font-size: 12px; }\n"
                "#terminal-content { padding: 16px; min-height: 300px; max-height: 80vh; overflow-y: auto; background: #0d0d0d; }\n"
                "#terminal-footer { background: #111; padding: 8px 16px; border-top: 1px solid #1a3a1a; color: #33ff33; font-size: 14px; }\n"
                ".event-block { opacity: 0; animation: fadeIn 0.3s ease forwards; }\n"
                "@keyframes fadeIn { to { opacity: 1; } }\n"
                ".event { padding: 2px 0; font-size: 13px; line-height: 1.5; color: #33ff33; font-family: 'Courier New', monospace; white-space: pre-wrap; word-break: break-all; }\n"
                ".event .ts { color: #558855; }\n"
                ".event.banner { color: #33ff33; padding: 8px 0; }\n"
                ".event.banner.end { color: #558855; }\n"
                ".event .label { display: inline-block; padding: 0 6px; border-radius: 2px; font-size: 11px; font-weight: bold; }\n"
                ".label-auth { background: #1a3a1a; color: #33ff33; }\n"
                ".label-http { background: #1a2a3a; color: #3399ff; }\n"
                ".label-alert { background: #3a1a1a; color: #ff3333; }\n"
                ".label-mitre { background: #2a1a3a; color: #cc66ff; }\n"
                ".label-ioc { background: #3a2a1a; color: #ff9933; }\n"
                ".event .success { color: #33ff33; }\n"
                ".event .fail { color: #ff3333; }\n"
                ".event .highlight { color: #ffff33; }\n"
                ".event .prompt { color: #33ff33; font-weight: bold; }\n"
                ".event .command { color: #ffffff; }\n"
                ".event pre.output { margin: 0; padding: 4px 0 4px 20px; color: #88cc88; white-space: pre-wrap; word-break: break-all; font-family: 'Courier New', monospace; font-size: 13px; }\n"
                ".event .code { color: #ff9933; }\n"
                ".event .conf { color: #558855; font-size: 11px; }\n"
                ".event .mitre-link { color: #cc66ff; text-decoration: none; }\n"
                ".event .mitre-link:hover { text-decoration: underline; }\n"
                ".event .ioc-value { color: #ff9933; }\n"
                ".event.sev-high { border-left: 3px solid #ff3333; padding-left: 8px; }\n"
                ".event.sev-critical { border-left: 3px solid #ff0000; padding-left: 8px; background: rgba(255,0,0,0.05); }\n"
                ".blink { animation: blink-anim 1s step-end infinite; }\n"
                "@keyframes blink-anim { 50% { opacity: 0; } }\n"
                "#terminal-content::-webkit-scrollbar { width: 6px; }\n"
                "#terminal-content::-webkit-scrollbar-track { background: #111; }\n"
                "#terminal-content::-webkit-scrollbar-thumb { background: #1a3a1a; border-radius: 3px; }\n"
            )
        ).replace(
            "{{JS_PLACEHOLDER}}",
            (
                "/** Typewriter animation for session replay */\n"
                "(function() {{\n"
                "  var blocks = document.querySelectorAll('.event-block');\n"
                "  var idx = 0;\n"
                "  function showNext() {{\n"
                "    if (idx >= blocks.length) return;\n"
                "    var block = blocks[idx];\n"
                "    block.style.opacity = '1';\n"
                "    block.scrollIntoView({{ behavior: 'smooth', block: 'nearest' }});\n"
                "    idx++;\n"
                "    // Random delay between 100 and 600ms to simulate typing\n"
                "    var delay = 100 + Math.random() * 500;\n"
                "    setTimeout(showNext, delay);\n"
                "  }}\n"
                "  showNext();\n"
                "}})();\n"
            )
        )

    def replay_markdown(self) -> str:
        """Generate a Markdown transcript of the session.

        Returns:
            A Markdown-formatted session transcript.
        """
        lines = [
            f"# Session Replay — `{self.session_id}`",
            "",
            f"- **Session ID:** `{self.session_id}`",
            f"- **Started:** {self._start_time.isoformat()}",
            f"- **Duration:** {self.get_duration():.1f}s",
            f"- **Total Commands:** {self.get_command_count()}",
            f"- **MITRE Techniques:** {len(self._mitre_ttps)}",
            f"- **IOCs:** {len(self._iocs)}",
            "",
            "---",
            "",
        ]
        for event in self.get_timeline():
            ts = event["timestamp"]
            etype = event["type"]
            data = event["data"]

            if etype == "login":
                lines.append(
                    f"### 🔑 Login (`{data.get('service', '?')}`)\n\n"
                    f"- **Time:** {ts}\n"
                    f"- **User:** `{data.get('username', '?')}`\n"
                    f"- **Password:** `{data.get('password', '?')}`\n"
                    f"- **Success:** {'✅' if data.get('success', True) else '❌'}\n"
                )
            elif etype == "command":
                cmd = data.get("command", "")
                output = data.get("output", "")
                lines.append(f"### 💻 `$ {cmd}`\n")
                if output:
                    lines.append("```\n" + output.rstrip("\n") + "\n```\n")
            elif etype == "http_req":
                lines.append(
                    f"### 🌐 HTTP {data.get('method', '?')} {data.get('path', '?')}\n\n"
                    f"- **Time:** {ts}\n"
                    f"- **Response:** {data.get('response_code', '?')}\n"
                )
            elif etype == "file_access":
                lines.append(
                    f"### 📄 File {data.get('action', '?').title()}\n\n"
                    f"- **Path:** `{data.get('path', '?')}`\n"
                    f"- **Time:** {ts}\n"
                )
            elif etype == "download":
                lines.append(
                    f"### ⬇️ Download\n\n"
                    f"- **File:** `{data.get('filename', '?')}`\n"
                    f"- **Source IP:** `{data.get('source_ip', '?')}`\n"
                    f"- **Time:** {ts}\n"
                )
            elif etype == "upload":
                lines.append(
                    f"### ⬆️ Upload\n\n"
                    f"- **File:** `{data.get('filename', '?')}`\n"
                    f"- **Size:** {data.get('size', 0)} bytes\n"
                    f"- **SHA256:** `{data.get('sha256', '?')}`\n"
                    f"- **Time:** {ts}\n"
                )
            elif etype == "alert":
                lines.append(
                    f"### ⚠️ Alert\n\n"
                    f"- **Message:** {data.get('message', '')}\n"
                    f"- **Time:** {ts}\n"
                )
            elif etype == "mitre_ttp":
                tid = data.get("technique_id", "?")
                lines.append(
                    f"### 🛡️ MITRE ATT&CK — [{tid}](https://attack.mitre.org/techniques/{tid}/)\n\n"
                    f"- **Technique:** {data.get('technique_name', '')}\n"
                    f"- **Confidence:** {float(data.get('confidence', 0)):.2f}\n"
                    f"- **Time:** {ts}\n"
                )
            elif etype == "ioc":
                lines.append(
                    f"### 🔴 IOC ({data.get('severity', 'medium').upper()})\n\n"
                    f"- **Type:** {data.get('ioc_type', '?')}\n"
                    f"- **Value:** `{data.get('value', '?')}`\n"
                    f"- **Time:** {ts}\n"
                )
            else:
                lines.append(f"### {etype}\n\n```json\n{json.dumps(data, indent=2, default=str)}\n```\n")

        lines.append("---\n*End of replay*\n")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        """Return the full session data as a dictionary.

        Returns:
            A serializable dict with all session metadata and events.
        """
        return {
            "session_id": self.session_id,
            "start_time": self._start_time.isoformat(),
            "end_time": self._end_time.isoformat() if self._end_time else None,
            "duration_seconds": self.get_duration(),
            "command_count": self.get_command_count(),
            "typedelay_avg": self.get_typedelay_avg(),
            "events": self._events,
            "mitre_ttps": self._mitre_ttps,
            "iocs": self._iocs,
        }

    def __repr__(self) -> str:
        return (
            f"<SessionRecorder id={self.session_id!r} "
            f"events={len(self._events)} "
            f"duration={self.get_duration():.1f}s>"
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _h(text: str) -> str:
        """HTML-escape a string."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )


class SessionManager:
    """Manages multiple active session recorders.

    Provides factory and lifecycle methods for SessionRecorder instances.

    Attributes:
        db: Optional database handle passed to each recorder.
    """

    def __init__(self, db: Any = None) -> None:
        self.db = db
        self._sessions: Dict[str, SessionRecorder] = {}

    def get_or_create(self, session_id: str) -> SessionRecorder:
        """Get an existing recorder or create a new one.

        Args:
            session_id: Unique session identifier.

        Returns:
            A SessionRecorder instance.
        """
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionRecorder(session_id, db=self.db)
        return self._sessions[session_id]

    def get(self, session_id: str) -> Optional[SessionRecorder]:
        """Get an existing session recorder.

        Args:
            session_id: Session identifier to look up.

        Returns:
            The SessionRecorder, or None if not found.
        """
        return self._sessions.get(session_id)

    def get_all_active(self) -> List[SessionRecorder]:
        """Return all currently active session recorders.

        Returns:
            List of active SessionRecorder instances.
        """
        return list(self._sessions.values())

    def get_active_count(self) -> int:
        """Return the number of active sessions.

        Returns:
            Count of active session recorders.
        """
        return len(self._sessions)

    def remove(self, session_id: str) -> Optional[SessionRecorder]:
        """Close, save, and remove a session recorder.

        Args:
            session_id: Session to remove.

        Returns:
            The removed SessionRecorder, or None if not found.
        """
        recorder = self._sessions.pop(session_id, None)
        if recorder is not None:
            recorder.close()
            recorder.save()
        return recorder

    def cleanup_old(self, max_age_seconds: int = 3600) -> int:
        """Remove sessions older than *max_age_seconds*.

        Args:
            max_age_seconds: Maximum age in seconds (default 1 hour).

        Returns:
            Number of sessions removed.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        removed = 0
        for sid in list(self._sessions.keys()):
            recorder = self._sessions[sid]
            age = (now - recorder._start_time).total_seconds()
            if age > max_age_seconds:
                self.remove(sid)
                removed += 1
        return removed
