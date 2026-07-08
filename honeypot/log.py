"""
Logging module for the Honeypot.

Provides dual logging: structured JSON logs (for analysis) and
colorized console output (for real-time monitoring with alerts).
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from pythonjsonlogger import jsonlogger

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
JSON_LOG_PATH = LOG_DIR / "honeypot.json"
CONSOLE_LOG_PATH = LOG_DIR / "honeypot_console.log"

_logger: Optional[logging.Logger] = None


def _get_logger() -> logging.Logger:
    global _logger
    if _logger is None:
        _logger = logging.getLogger("honeypot")
        _logger.setLevel(logging.INFO)

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    if not _logger.handlers:
        json_handler = logging.FileHandler(str(JSON_LOG_PATH), encoding="utf-8")
        json_fmt = jsonlogger.JsonFormatter(
            "%(asctime)s %(levelname)s %(name)s %(message)s",
            rename_fields={"asctime": "time", "levelname": "level"},
        )
        json_handler.setFormatter(json_fmt)
        _logger.addHandler(json_handler)

        console_handler = logging.StreamHandler(sys.stdout)
        console_fmt = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        console_handler.setFormatter(console_fmt)
        _logger.addHandler(console_handler)

        file_handler = logging.FileHandler(str(CONSOLE_LOG_PATH), encoding="utf-8")
        file_handler.setFormatter(console_fmt)
        _logger.addHandler(file_handler)

    return _logger


# ANSI color codes for console alerts
COLORS = {
    "SSH": "\033[91m",       # Red
    "HTTP": "\033[93m",      # Yellow
    "INFO": "\033[94m",      # Blue
    "ALERT": "\033[95m",     # Magenta
    "RESET": "\033[0m",      # Reset
}


def log_attack(
    service: str,
    session_id: str,
    src_ip: str,
    src_port: int,
    username: Optional[str] = None,
    password: Optional[str] = None,
    payload: Optional[str] = None,
    request_path: Optional[str] = None,
    user_agent: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    """Log a honeypot attack event with dual output.

    Logs to both the structured JSON file and the colorized console
    with service-specific alert colors.

    Args:
        service: Service name ('SSH', 'HTTP', etc.).
        session_id: Unique session identifier.
        src_ip: Attacker source IP address.
        src_port: Attacker source port.
        username: Attempted username (if captured).
        password: Attempted password (if captured).
        payload: Raw payload or command data.
        request_path: HTTP request path (for HTTP service).
        user_agent: HTTP User-Agent header.
        extra: Additional key-value pairs for the log entry.
    """
    logger = _get_logger()

    log_data: Dict[str, Any] = {
        "service": service,
        "session_id": session_id,
        "src_ip": src_ip,
        "src_port": src_port,
        "username": username or "",
        "password": password or "",
        "payload": payload or "",
        "request_path": request_path or "",
        "user_agent": user_agent or "",
    }
    if extra:
        log_data.update(extra)

    # Build a concise, human-readable console message with color
    color = COLORS.get(service.upper(), COLORS["ALERT"])
    reset = COLORS["RESET"]

    creds = f" ({username}:{password})" if username and password else ""
    path_info = f" [{request_path}]" if request_path else ""
    ua_info = f" UA={user_agent[:60]}" if user_agent else ""
    payload_info = f" cmd={payload}" if payload else ""

    msg = (
        f"{color}[{service:4s}]{reset} "
        f"src={src_ip}:{src_port}{creds}{path_info}{ua_info}{payload_info}"
    )

    level = logging.WARNING if service.upper() in ("SSH", "HTTP", "ALERT") else logging.INFO
    logger.log(level, msg, extra=log_data)


def log_event(message: str, level: str = "INFO") -> None:
    """Log a general honeypot event.

    Args:
        message: The event message.
        level: Log level ('INFO', 'WARNING', 'ERROR').
    """
    logger = _get_logger()
    log_level = getattr(logging, level.upper(), logging.INFO)
    logger.log(log_level, message)


def get_log_summary(log_path: Optional[Path] = None, num_lines: int = 100) -> str:
    """Return a summary of recent log entries.

    Args:
        log_path: Path to the JSON log file.
        num_lines: Number of recent lines to include.

    Returns:
        A formatted string with recent log entries.
    """
    path = log_path or JSON_LOG_PATH
    if not path.exists():
        return "No log entries found."

    lines = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            all_lines = f.readlines()
        for line in all_lines[-num_lines:]:
            try:
                data = json.loads(line.strip())
                lines.append(
                    f'{data.get("time", "?"):26s} | {data.get("service", "?"):6s} | '
                    f'{data.get("src_ip", "?"):15s}:{str(data.get("src_port", "?")):5s} | '
                    f'{data.get("username", ""):12s} | '
                    f'{data.get("request_path", "") or data.get("payload", "")}'
                )
            except (json.JSONDecodeError, KeyError):
                lines.append(line.strip())
    except IOError as e:
        return f"Error reading log: {e}"

    return "\n".join(lines) if lines else "No log entries found."
