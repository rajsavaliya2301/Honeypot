"""Tests for the Honeypot database module."""

from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from honeypot.database import AttackDatabase


@pytest.fixture
def db() -> AttackDatabase:
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    return AttackDatabase(Path(tmp.name))


@pytest.fixture
def populated_db(db: AttackDatabase) -> AttackDatabase:
    db.insert_attack(
        service="SSH",
        session_id="sess-1",
        src_ip="10.0.0.1",
        src_port=54321,
        username="root",
        password="admin",
        payload="ls -la",
    )
    db.insert_attack(
        service="HTTP",
        session_id="sess-2",
        src_ip="10.0.0.2",
        src_port=12345,
        username="",
        password="",
        payload="",
        request_path="/admin",
        user_agent="curl/8.0",
    )
    db.insert_session({"id": "sess-1", "service": "SSH", "src_ip": "10.0.0.1", "src_port": 54321, "username": "root", "status": "active"})
    db.insert_command("sess-1", "ls -la", "total 0", 10, "/root")
    db.insert_ioc(1, "sess-1", "ip", "10.0.0.1", "high", "SSH login")
    db.insert_mitre_ttp(1, "T1110", "Brute Force", "Credential Access", 0.9)
    db.insert_classification(1, "login", "brute_force", 0.85, "high", "Repeated SSH login attempts")
    db.insert_threat_score(1, 75, "high", 0.8, "Block IP", {"payload_len": 6})
    db.insert_fingerprint("sess-1", "fp-001", '{"tool": "hydra"}', "automated", 0.95)
    db.insert_campaign({"campaign_id": "camp-001", "data": {"name": "Test Campaign"}})
    db.add_attack_to_campaign("camp-001", 1)
    db.insert_canary_token({"token_id": "tok-001", "token_type": "password", "name": "Test Token", "token_value": "secret123"})
    db.update_canary_token("tok-001", triggered=1, trigger_count=2)
    db.insert_token_trigger("tok-001", "10.0.0.9", "Mozilla/5.0")
    db.insert_file_upload({"session_id": "sess-1", "filename": "evil.exe", "size": 1024, "sha256": "a" * 64, "md5": "b" * 32, "file_type": "PE executable", "verdict": "malicious", "malicious_score": 0.95})
    db.insert_evidence(1, "payload", '{"cmd": "ls -la"}', "hash123")
    db.insert_alert("critical", "IOCExtractor", "Malicious IP detected", '{"ip": "10.0.0.1"}')
    return db


class TestAttackDatabase:
    def test_init_creates_tables(self, db: AttackDatabase) -> None:
        # If init succeeds, tables exist
        assert db.db_path.exists()
        stats = db.get_statistics()
        assert stats["total_attacks"] == 0

    def test_insert_attack(self, db: AttackDatabase) -> None:
        attack_id = db.insert_attack("SSH", "sess-1", "10.0.0.1", 54321, "root", "admin", "ls")
        assert attack_id > 0

    def test_insert_attack_no_optional(self, db: AttackDatabase) -> None:
        attack_id = db.insert_attack("HTTP", "sess-2", "10.0.0.2", 80)
        assert attack_id > 0

    def test_get_recent_attacks(self, populated_db: AttackDatabase) -> None:
        attacks = populated_db.get_recent_attacks(10)
        assert len(attacks) >= 2

    def test_get_recent_attacks_order(self, populated_db: AttackDatabase) -> None:
        attacks = populated_db.get_recent_attacks(10)
        assert attacks[0]["id"] >= attacks[1]["id"]

    def test_get_attack_exists(self, populated_db: AttackDatabase) -> None:
        attack = populated_db.get_attack(1)
        assert attack is not None
        assert attack["service"] == "SSH"

    def test_get_attack_not_found(self, db: AttackDatabase) -> None:
        assert db.get_attack(999) is None

    def test_search_attacks_query(self, populated_db: AttackDatabase) -> None:
        results, total = populated_db.search_attacks(query="10.0.0.1")
        assert total >= 1
        assert results[0]["src_ip"] == "10.0.0.1"

    def test_search_attacks_filter(self, populated_db: AttackDatabase) -> None:
        results, total = populated_db.search_attacks(filters={"service": "HTTP"})
        assert total == 1

    def test_search_attacks_query_and_filter(self, populated_db: AttackDatabase) -> None:
        results, total = populated_db.search_attacks(query="10.0.0.1", filters={"service": "SSH"})
        assert total >= 1

    def test_search_attacks_no_match(self, populated_db: AttackDatabase) -> None:
        results, total = populated_db.search_attacks(query="nonexistent")
        assert total == 0

    def test_search_attacks_pagination(self, populated_db: AttackDatabase) -> None:
        results, total = populated_db.search_attacks(limit=1, offset=0)
        assert len(results) == 1
        assert total >= 2

    def test_get_statistics(self, populated_db: AttackDatabase) -> None:
        stats = populated_db.get_statistics()
        assert stats["total_attacks"] >= 2
        assert stats["total_sessions"] >= 1
        assert stats["total_commands"] >= 1
        assert stats["total_iocs"] >= 1
        assert stats["total_alerts"] >= 1
        assert stats["active_sessions"] >= 1
        assert stats["total_canary_tokens"] >= 1
        assert stats["total_uploads"] >= 1
        assert stats["total_campaigns"] >= 1
        assert "SSH" in stats["by_service"]
        assert stats["by_service"]["HTTP"] == 1

    def test_get_statistics_empty(self, db: AttackDatabase) -> None:
        stats = db.get_statistics()
        assert stats["total_attacks"] == 0

    def test_get_dashboard_data(self, populated_db: AttackDatabase) -> None:
        data = populated_db.get_dashboard_data()
        assert len(data["recent_attacks"]) >= 2
        assert len(data["active_sessions"]) >= 1
        assert len(data["recent_alerts"]) >= 1
        assert len(data["triggered_tokens"]) >= 1

    def test_clear(self, populated_db: AttackDatabase) -> None:
        populated_db.clear()
        assert populated_db.attack_count == 0

    def test_attack_count(self, db: AttackDatabase) -> None:
        assert db.attack_count == 0
        db.insert_attack("SSH", "sess-1", "10.0.0.1", 54321)
        assert db.attack_count == 1

    def test_get_attacks_over_time(self, populated_db: AttackDatabase) -> None:
        data = populated_db.get_attacks_over_time()
        assert isinstance(data, list)
        if data:
            assert "timestamp" in data[0]
            assert "count" in data[0]

    def test_insert_and_get_session(self, db: AttackDatabase) -> None:
        db.insert_session({"id": "sess-test", "service": "SSH", "src_ip": "10.0.0.1", "src_port": 54321, "username": "root", "status": "active"})
        session = db.get_session("sess-test")
        assert session is not None
        assert session["service"] == "SSH"

    def test_get_session_not_found(self, db: AttackDatabase) -> None:
        assert db.get_session("nonexistent") is None

    def test_update_session(self, db: AttackDatabase) -> None:
        db.insert_session({"id": "sess-upd", "service": "SSH", "src_ip": "10.0.0.1", "status": "active"})
        db.update_session("sess-upd", status="closed", duration=120.0)
        session = db.get_session("sess-upd")
        assert session["status"] == "closed"
        assert session["duration"] == 120.0

    def test_update_session_no_updates(self, db: AttackDatabase) -> None:
        db.insert_session({"id": "sess-noup", "service": "SSH", "status": "active"})
        db.update_session("sess-noup")  # no error

    def test_get_active_sessions(self, db: AttackDatabase) -> None:
        db.insert_session({"id": "sess-act1", "service": "SSH", "status": "active"})
        db.insert_session({"id": "sess-act2", "service": "HTTP", "status": "closed"})
        active = db.get_active_sessions()
        assert len(active) == 1
        assert active[0]["id"] == "sess-act1"

    def test_insert_and_get_commands(self, db: AttackDatabase) -> None:
        db.insert_session({"id": "sess-cmd", "service": "SSH", "status": "active"})
        cmd_id = db.insert_command("sess-cmd", "whoami", "root", 5, "/tmp")
        assert cmd_id > 0
        commands = db.get_session_commands("sess-cmd")
        assert len(commands) == 1

    def test_get_commands_empty(self, db: AttackDatabase) -> None:
        assert db.get_session_commands("nonexistent") == []

    # ── IOC Tests ──

    def test_insert_and_get_iocs(self, populated_db: AttackDatabase) -> None:
        iocs = populated_db.get_iocs(attack_id=1)
        assert len(iocs) >= 1

    def test_get_iocs_by_session(self, populated_db: AttackDatabase) -> None:
        iocs = populated_db.get_iocs(session_id="sess-1")
        assert len(iocs) >= 1

    def test_get_iocs_all(self, populated_db: AttackDatabase) -> None:
        iocs = populated_db.get_iocs()
        assert len(iocs) >= 1

    # ── MITRE Tests ──

    def test_insert_and_get_mitre(self, populated_db: AttackDatabase) -> None:
        ttps = populated_db.get_attack_mitre_ttps(1)
        assert len(ttps) >= 1
        assert ttps[0]["technique_id"] == "T1110"

    def test_get_mitre_empty(self, db: AttackDatabase) -> None:
        assert db.get_attack_mitre_ttps(999) == []

    # ── Classification Tests ──

    def test_insert_and_get_classifications(self, populated_db: AttackDatabase) -> None:
        classes = populated_db.get_attack_classifications(1)
        assert len(classes) >= 1
        assert classes[0]["attack_type"] == "brute_force"

    def test_get_classifications_empty(self, db: AttackDatabase) -> None:
        assert db.get_attack_classifications(999) == []

    # ── Threat Score Tests ──

    def test_insert_and_get_threat_score(self, populated_db: AttackDatabase) -> None:
        score = populated_db.get_attack_threat_score(1)
        assert score is not None
        assert score["overall_score"] == 75

    def test_get_threat_score_not_found(self, db: AttackDatabase) -> None:
        assert db.get_attack_threat_score(999) is None

    # ── Fingerprint Tests ──

    def test_insert_and_get_fingerprint(self, populated_db: AttackDatabase) -> None:
        fp = populated_db.get_fingerprint("sess-1")
        assert fp is not None
        assert fp["fingerprint_id"] == "fp-001"

    def test_get_fingerprint_not_found(self, db: AttackDatabase) -> None:
        assert db.get_fingerprint("nonexistent") is None

    # ── Campaign Tests ──

    def test_insert_campaign_and_attacks(self, populated_db: AttackDatabase) -> None:
        campaigns = populated_db.get_campaigns()
        assert len(campaigns) >= 1
        assert campaigns[0]["campaign_id"] == "camp-001"

    def test_get_campaigns_empty(self, db: AttackDatabase) -> None:
        assert db.get_campaigns() == []

    # ── Canary Token Tests ──

    def test_insert_and_get_canary_tokens(self, populated_db: AttackDatabase) -> None:
        tokens = populated_db.get_canary_tokens()
        assert len(tokens) >= 1

    def test_get_canary_tokens_triggered_only(self, populated_db: AttackDatabase) -> None:
        tokens = populated_db.get_canary_tokens(triggered_only=True)
        assert all(t["triggered"] == 1 for t in tokens)

    def test_get_canary_tokens_empty(self, db: AttackDatabase) -> None:
        assert db.get_canary_tokens() == []

    def test_insert_and_get_token_triggers(self, populated_db: AttackDatabase) -> None:
        triggers = populated_db.get_token_triggers("tok-001")
        assert len(triggers) >= 1
        assert triggers[0]["source_ip"] == "10.0.0.9"

    # ── File Upload Tests ──

    def test_insert_and_get_file_uploads(self, populated_db: AttackDatabase) -> None:
        uploads = populated_db.get_file_uploads()
        assert len(uploads) >= 1

    def test_get_file_uploads_by_session(self, populated_db: AttackDatabase) -> None:
        uploads = populated_db.get_file_uploads(session_id="sess-1")
        assert len(uploads) >= 1

    def test_get_file_uploads_empty(self, db: AttackDatabase) -> None:
        assert db.get_file_uploads() == []

    # ── Evidence Tests ──

    def test_insert_and_get_evidence(self, populated_db: AttackDatabase) -> None:
        ev = populated_db.get_evidence(1)
        assert len(ev) >= 1
        assert ev[0]["hash"] == "hash123"

    def test_get_evidence_empty(self, db: AttackDatabase) -> None:
        assert db.get_evidence(999) == []

    # ── Alert Tests ──

    def test_insert_and_get_alerts(self, populated_db: AttackDatabase) -> None:
        alerts = populated_db.get_alerts()
        assert len(alerts) >= 1

    def test_get_alerts_unacknowledged(self, db: AttackDatabase) -> None:
        db.insert_alert("high", "test", "msg")
        alerts = db.get_alerts(unacknowledged_only=True)
        assert len(alerts) == 1

    def test_acknowledge_alert(self, db: AttackDatabase) -> None:
        alert_id = db.insert_alert("low", "test", "ack me")
        db.acknowledge_alert(alert_id)
        alerts = db.get_alerts(unacknowledged_only=True)
        assert len(alerts) == 0

    # ── Bulk Insert ──

    def test_bulk_insert_attacks(self, db: AttackDatabase) -> None:
        records = [
            {"service": "SSH", "session_id": "sess-b1", "src_ip": "10.0.0.1", "src_port": 22, "username": "root", "password": "admin", "payload": "ls"},
            {"service": "HTTP", "session_id": "sess-b2", "src_ip": "10.0.0.2", "src_port": 80, "request_path": "/admin"},
        ]
        count = db.bulk_insert_attacks(records)
        assert count == 2

    def test_bulk_insert_attacks_empty(self, db: AttackDatabase) -> None:
        assert db.bulk_insert_attacks([]) == 0

    def test_bulk_insert_iocs(self, populated_db: AttackDatabase) -> None:
        count = populated_db.bulk_insert_iocs([
            {"attack_id": 1, "session_id": "sess-1", "ioc_type": "domain", "value": "evil.com", "severity": "high", "context": "test"},
        ])
        assert count == 1

    def test_bulk_insert_alerts(self, populated_db: AttackDatabase) -> None:
        count = populated_db.bulk_insert_alerts([
            {"level": "low", "source": "test", "message": "bulk alert"},
            {"level": "info", "source": "test", "message": "second"},
        ])
        assert count == 2
