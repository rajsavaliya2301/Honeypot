"""Tests for the Honeypot session recording and replay module."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone, timedelta
from typing import Any, Dict

import pytest

from honeypot.session_recorder import SessionRecorder, SessionManager


class TestSessionRecorder:
    def test_initial_state(self) -> None:
        sr = SessionRecorder("test-session")
        assert sr.session_id == "test-session"
        assert sr.get_events() == []
        assert len(sr._iocs) == 0
        assert len(sr._mitre_ttps) == 0

    def test_record_event(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_event("custom", {"key": "value"})
        events = sr.get_events()
        assert len(events) == 1
        assert events[0]["type"] == "custom"
        assert events[0]["data"]["key"] == "value"
        assert "timestamp" in events[0]

    def test_record_event_with_timestamp(self) -> None:
        sr = SessionRecorder("s1")
        ts = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        sr.record_event("custom", {"a": 1}, timestamp=ts)
        assert sr.get_events()[0]["timestamp"] == ts.isoformat()

    def test_record_command(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("ls -la", "total 42\n-rw-r--r-- 1 root root\n", duration=0.5)
        events = sr.get_events()
        assert len(events) == 1
        assert events[0]["type"] == "command"
        assert events[0]["data"]["command"] == "ls -la"
        assert events[0]["data"]["duration"] == 0.5

    def test_record_login(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_login("root", "toor", success=True, service="SSH")
        ev = sr.get_events()[0]
        assert ev["type"] == "login"
        assert ev["data"]["username"] == "root"
        assert ev["data"]["password"] == "toor"
        assert ev["data"]["success"] is True
        assert ev["data"]["service"] == "SSH"

    def test_record_login_failed(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_login("admin", "wrong", success=False, service="TELNET")
        assert sr.get_events()[0]["data"]["success"] is False

    def test_record_http(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_http("GET", "/admin", data="", response_code=404)
        ev = sr.get_events()[0]
        assert ev["type"] == "http_req"
        assert ev["data"]["method"] == "GET"
        assert ev["data"]["path"] == "/admin"
        assert ev["data"]["response_code"] == 404

    def test_record_http_method_uppercased(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_http("post", "/login")
        assert sr.get_events()[0]["data"]["method"] == "POST"

    def test_record_download(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_download("exploit.sh", "10.0.0.5")
        ev = sr.get_events()[0]
        assert ev["type"] == "download"
        assert ev["data"]["filename"] == "exploit.sh"
        assert ev["data"]["source_ip"] == "10.0.0.5"

    def test_record_upload(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_upload("backdoor.php", "abc123def456", 1024)
        ev = sr.get_events()[0]
        assert ev["type"] == "upload"
        assert ev["data"]["filename"] == "backdoor.php"
        assert ev["data"]["sha256"] == "abc123def456"
        assert ev["data"]["size"] == 1024

    def test_record_file_access(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_file_access("/etc/passwd", "read")
        ev = sr.get_events()[0]
        assert ev["type"] == "file_access"
        assert ev["data"]["path"] == "/etc/passwd"
        assert ev["data"]["action"] == "read"

    def test_record_mitre(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_mitre("T1059", "Command and Scripting Interpreter", confidence=0.85)
        assert len(sr._mitre_ttps) == 1
        assert sr._mitre_ttps[0]["technique_id"] == "T1059"
        assert sr._mitre_ttps[0]["confidence"] == 0.85

        # Also recorded as an event
        mitre_events = [e for e in sr.get_events() if e["type"] == "mitre_ttp"]
        assert len(mitre_events) == 1

    def test_record_mitre_clamps_confidence(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_mitre("T1000", "Test", confidence=99.0)
        assert sr._mitre_ttps[0]["confidence"] == 1.0
        sr.record_mitre("T1001", "Test2", confidence=-5.0)
        assert sr._mitre_ttps[1]["confidence"] == 0.0

    def test_record_ioc(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_ioc("ip", "192.168.1.1", severity="high")
        assert len(sr._iocs) == 1
        assert sr._iocs[0]["ioc_type"] == "ip"
        assert sr._iocs[0]["value"] == "192.168.1.1"
        assert sr._iocs[0]["severity"] == "high"

        ioc_events = [e for e in sr.get_events() if e["type"] == "ioc"]
        assert len(ioc_events) == 1

    def test_close_sets_end_time(self) -> None:
        sr = SessionRecorder("s1")
        sr.close()
        assert sr._end_time is not None

    def test_get_duration_active_session(self) -> None:
        sr = SessionRecorder("s1")
        dur = sr.get_duration()
        assert dur >= 0.0

    def test_get_duration_closed_session(self) -> None:
        sr = SessionRecorder("s1")
        sr.close()
        dur = sr.get_duration()
        assert dur >= 0.0

    def test_get_timeline_chronological(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_event("a", {"i": 1})
        sr.record_event("b", {"i": 2})
        tl = sr.get_timeline()
        assert len(tl) == 2
        assert tl[0]["type"] == "a"
        assert tl[1]["type"] == "b"

    def test_get_command_count(self) -> None:
        sr = SessionRecorder("s1")
        assert sr.get_command_count() == 0
        sr.record_command("ls", "")
        assert sr.get_command_count() == 1
        sr.record_command("pwd", "/root")
        assert sr.get_command_count() == 2

    def test_get_typedelay_avg_single_command(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("ls", "")
        assert sr.get_typedelay_avg() == 0.0

    def test_get_typedelay_avg_two_commands(self) -> None:
        sr = SessionRecorder("s1")
        t1 = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2025, 1, 1, 12, 0, 5, tzinfo=timezone.utc)
        sr.record_event("command", {"command": "ls", "output": ""}, timestamp=t1)
        sr.record_event("command", {"command": "pwd", "output": ""}, timestamp=t2)
        assert sr.get_typedelay_avg() == 5.0

    def test_get_typedelay_avg_no_commands(self) -> None:
        sr = SessionRecorder("s1")
        assert sr.get_typedelay_avg() == 0.0

    def test_replay_text_structure(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_login("root", "toor", success=True)
        sr.record_command("ls", "file1\nfile2\n", duration=0.1)
        sr.record_mitre("T1059", "Scripting", confidence=0.8)
        sr.record_ioc("ip", "10.0.0.1", severity="medium")
        sr.close()

        text = sr.replay_text()
        assert "SESSION REPLAY" in text
        assert "s1" in text
        assert "LOGIN" in text
        assert "$ ls" in text
        assert "MITRE T1059" in text
        assert "IOC [MEDIUM]" in text
        assert "END OF REPLAY" in text

    def test_replay_text_http_event(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_http("GET", "/shell.php", response_code=200)
        text = sr.replay_text()
        assert "HTTP GET /shell.php -> 200" in text

    def test_replay_text_download_event(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_download("malware.exe", "1.2.3.4")
        text = sr.replay_text()
        assert "DOWNLOAD malware.exe from 1.2.3.4" in text

    def test_replay_text_upload_event(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_upload("evil.php", "abcd", 2048)
        text = sr.replay_text()
        assert "UPLOAD evil.php (2048 bytes)" in text

    def test_replay_text_file_access(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_file_access("/etc/shadow", "read")
        text = sr.replay_text()
        assert "FILE read /etc/shadow" in text

    def test_replay_text_alert(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_event("alert", {"message": "Suspicious activity detected"})
        text = sr.replay_text()
        assert "ALERT Suspicious activity detected" in text

    def test_replay_text_generic_event(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_event("custom_type", {"foo": "bar"})
        text = sr.replay_text()
        assert "custom_type" in text

    def test_replay_html_structure(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("whoami", "root\n")
        html = sr.replay_html()
        assert "<!DOCTYPE html>" in html
        assert "Session Replay" in html
        assert "whoami" in html
        assert "STYLE_PLACEHOLDER" not in html
        assert "JS_PLACEHOLDER" not in html
        assert "terminal" in html

    def test_replay_html_escapes_xss(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command('echo <script>alert("xss")</script>', "")
        html = sr.replay_html()
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html

    def test_replay_markdown_structure(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("id", "uid=0(root)", duration=0.1)
        sr.record_mitre("T1059", "Scripting", confidence=0.7)
        md = sr.replay_markdown()
        assert "# Session Replay" in md
        assert "s1" in md
        assert "`$ id`" in md
        assert "T1059" in md

    def test_replay_markdown_escapes_properly(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("echo hello", "hello\nworld\n")
        md = sr.replay_markdown()
        assert "```" in md
        assert "hello\nworld" in md

    def test_to_dict(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("ls", "output")
        sr.record_ioc("hash", "deadbeef", severity="high")
        sr.record_mitre("T1059", "Scripting", confidence=0.5)
        sr.close()
        d = sr.to_dict()
        assert d["session_id"] == "s1"
        assert d["command_count"] == 1
        assert d["duration_seconds"] >= 0.0
        assert len(d["events"]) == 3
        assert len(d["mitre_ttps"]) == 1
        assert len(d["iocs"]) == 1
        assert d["start_time"] is not None
        assert d["end_time"] is not None

    def test_to_dict_active_session(self) -> None:
        sr = SessionRecorder("s1")
        d = sr.to_dict()
        assert d["end_time"] is None

    def test_repr(self) -> None:
        sr = SessionRecorder("test-session")
        r = repr(sr)
        assert "SessionRecorder" in r
        assert "test-session" in r

    def test_h_escapes_html(self) -> None:
        assert SessionRecorder._h("<>&\"'") == "&lt;&gt;&amp;&quot;&#x27;"

    def test_save_no_db_is_noop(self) -> None:
        sr = SessionRecorder("s1")
        sr.record_command("ls", "")
        sr.save()

    def test_save_with_db_calls_insert(self) -> None:
        class MockDB:
            def __init__(self) -> None:
                self.calls: list[dict] = []

            def insert_attack(self, **kwargs: Any) -> int:
                self.calls.append(kwargs)
                return 1

        db = MockDB()
        sr = SessionRecorder("s1", db=db)
        sr.record_command("ls", "output")
        sr.save()
        assert len(db.calls) == 1
        assert db.calls[0]["service"] == "SESSION"
        assert db.calls[0]["session_id"] == "s1"
        payload = json.loads(db.calls[0]["payload"])
        assert payload["type"] == "command"

    def test_save_db_exception_does_not_raise(self) -> None:
        class BrokenDB:
            def insert_attack(self, **kwargs: Any) -> int:
                raise RuntimeError("DB error")

        sr = SessionRecorder("s1", db=BrokenDB())
        sr.record_command("ls", "")
        sr.save()


class MockRecorderDB:
    def __init__(self) -> None:
        self.sessions: dict[str, SessionRecorder] = {}


class TestSessionManager:
    def test_get_or_create_new(self) -> None:
        sm = SessionManager()
        sr = sm.get_or_create("sess-1")
        assert isinstance(sr, SessionRecorder)
        assert sr.session_id == "sess-1"

    def test_get_or_create_existing(self) -> None:
        sm = SessionManager()
        sr1 = sm.get_or_create("sess-1")
        sr2 = sm.get_or_create("sess-1")
        assert sr1 is sr2

    def test_get_existing(self) -> None:
        sm = SessionManager()
        sm.get_or_create("sess-1")
        sr = sm.get("sess-1")
        assert sr is not None
        assert sr.session_id == "sess-1"

    def test_get_missing(self) -> None:
        sm = SessionManager()
        assert sm.get("nonexistent") is None

    def test_get_all_active_empty(self) -> None:
        sm = SessionManager()
        assert sm.get_all_active() == []

    def test_get_all_active_multiple(self) -> None:
        sm = SessionManager()
        sm.get_or_create("s1")
        sm.get_or_create("s2")
        assert len(sm.get_all_active()) == 2

    def test_get_active_count(self) -> None:
        sm = SessionManager()
        assert sm.get_active_count() == 0
        sm.get_or_create("s1")
        assert sm.get_active_count() == 1

    def test_remove_existing(self) -> None:
        sm = SessionManager()
        sm.get_or_create("s1")
        removed = sm.remove("s1")
        assert removed is not None
        assert removed.session_id == "s1"
        assert sm.get("s1") is None

    def test_remove_missing(self) -> None:
        sm = SessionManager()
        assert sm.remove("nonexistent") is None

    def test_remove_calls_close_and_save(self) -> None:
        close_called = False
        save_called = False

        class TrackingRecorder(SessionRecorder):
            def close(self) -> None:
                nonlocal close_called
                close_called = True

            def save(self) -> None:
                nonlocal save_called
                save_called = True

        sm = SessionManager()
        sm._sessions["track"] = TrackingRecorder("track")
        sm.remove("track")
        assert close_called
        assert save_called

    def test_cleanup_old_removes_expired(self) -> None:
        sm = SessionManager()
        sr = SessionRecorder("old")
        sr._start_time = datetime.now(timezone.utc) - timedelta(seconds=7200)
        sm._sessions["old"] = sr
        sm.get_or_create("new")
        removed = sm.cleanup_old(max_age_seconds=3600)
        assert removed == 1
        assert sm.get("old") is None
        assert sm.get("new") is not None

    def test_cleanup_old_no_expired(self) -> None:
        sm = SessionManager()
        sm.get_or_create("fresh")
        assert sm.cleanup_old(max_age_seconds=3600) == 0
