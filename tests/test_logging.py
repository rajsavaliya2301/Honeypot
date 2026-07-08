"""Tests for the Honeypot logging module."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from honeypot.log import log_attack, log_event, get_log_summary


class TestLogging:
    def test_log_attack_creates_json_file(self) -> None:
        log_attack(
            service="TEST",
            session_id="sess-001",
            src_ip="192.168.1.1",
            src_port=54321,
            username="admin",
            password="secret",
        )
        log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot.json"
        assert log_path.exists()
        content = log_path.read_text(encoding="utf-8")
        assert '"service": "TEST"' in content
        assert '"username": "admin"' in content

    def test_log_attack_json_format(self) -> None:
        log_attack(
            service="SSH",
            session_id="sess-002",
            src_ip="10.0.0.1",
            src_port=12345,
            username="root",
            password="123456",
        )
        log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot.json"
        assert log_path.exists()
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        found = False
        for line in lines:
            if '"session_id": "sess-002"' in line:
                data = json.loads(line.strip())
                assert data["service"] == "SSH"
                assert data["src_ip"] == "10.0.0.1"
                assert data["username"] == "root"
                assert data["password"] == "123456"
                found = True
                break
        assert found, "Log entry with sess-002 not found"

    def test_log_event_info(self) -> None:
        log_event("Test info message", level="INFO")
        log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot_console.log"
        assert log_path.exists()

    def test_get_log_summary_empty(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("")
            tmp_path = Path(f.name)

        try:
            summary = get_log_summary(log_path=tmp_path)
            assert "No log entries found" in summary
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_get_log_summary_with_entries(self) -> None:
        log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot.json"
        if log_path.exists():
            summary = get_log_summary(num_lines=10)
            assert isinstance(summary, str)
            assert len(summary) > 0

    def test_log_attack_with_extra_fields(self) -> None:
        log_attack(
            service="HTTP",
            session_id="sess-003",
            src_ip="192.168.1.100",
            src_port=8080,
            request_path="/admin",
            user_agent="TestAgent/1.0",
            extra={"custom_field": "test_value"},
        )
        log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot.json"
        with open(log_path, "r", encoding="utf-8") as f:
            content = f.read()
        assert "custom_field" in content
