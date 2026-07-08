"""
Database module for the Honeypot.

Provides SQLite-based storage for captured attack data with
thread-safe insert and query operations.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class AttackDatabase:
    """Thread-safe SQLite database for storing captured attack events.

    Attributes:
        db_path: Path to the SQLite database file.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS attacks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        service TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        src_port INTEGER NOT NULL,
                        username TEXT DEFAULT '',
                        password TEXT DEFAULT '',
                        payload TEXT DEFAULT '',
                        request_path TEXT DEFAULT '',
                        user_agent TEXT DEFAULT '',
                        raw_data TEXT DEFAULT ''
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_attacks_timestamp
                    ON attacks(timestamp DESC)
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_attacks_src_ip
                    ON attacks(src_ip)
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_attacks_service
                    ON attacks(service)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        id TEXT PRIMARY KEY,
                        service TEXT,
                        src_ip TEXT,
                        src_port INTEGER,
                        username TEXT DEFAULT '',
                        start_time TEXT,
                        end_time TEXT,
                        duration REAL,
                        command_count INTEGER DEFAULT 0,
                        status TEXT DEFAULT 'active',
                        data TEXT DEFAULT '{}'
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS commands (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT REFERENCES sessions(id),
                        timestamp TEXT,
                        command TEXT,
                        output TEXT,
                        duration_ms INTEGER,
                        working_directory TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_commands_session
                    ON commands(session_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS iocs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        attack_id INTEGER REFERENCES attacks(id),
                        session_id TEXT REFERENCES sessions(id),
                        ioc_type TEXT,
                        value TEXT,
                        severity TEXT,
                        context TEXT,
                        timestamp TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_iocs_attack
                    ON iocs(attack_id)
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_iocs_session
                    ON iocs(session_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS mitre_ttps (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        attack_id INTEGER REFERENCES attacks(id),
                        technique_id TEXT,
                        technique_name TEXT,
                        tactic TEXT,
                        confidence REAL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_mitre_attack
                    ON mitre_ttps(attack_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS classifications (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        attack_id INTEGER REFERENCES attacks(id),
                        classifier_type TEXT,
                        attack_type TEXT,
                        confidence REAL,
                        severity TEXT,
                        reasoning TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_classifications_attack
                    ON classifications(attack_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS threat_scores (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        attack_id INTEGER REFERENCES attacks(id),
                        overall_score INTEGER,
                        severity TEXT,
                        confidence REAL,
                        recommendation TEXT,
                        factors_json TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_threat_scores_attack
                    ON threat_scores(attack_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS fingerprints (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT REFERENCES sessions(id),
                        fingerprint_id TEXT,
                        fingerprint_json TEXT,
                        skill_level TEXT,
                        automation_score REAL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_fingerprints_session
                    ON fingerprints(session_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS campaigns (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        campaign_id TEXT UNIQUE,
                        data_json TEXT,
                        created_at TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS campaign_attacks (
                        campaign_id TEXT,
                        attack_id INTEGER,
                        PRIMARY KEY (campaign_id, attack_id)
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS canary_tokens (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        token_id TEXT UNIQUE,
                        token_type TEXT,
                        name TEXT,
                        token_value TEXT,
                        created_at TEXT,
                        triggered INTEGER DEFAULT 0,
                        trigger_count INTEGER DEFAULT 0
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS token_triggers (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        token_id TEXT,
                        triggered_at TEXT,
                        source_ip TEXT,
                        user_agent TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_token_triggers_token
                    ON token_triggers(token_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS file_uploads (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT,
                        filename TEXT,
                        size INTEGER,
                        sha256 TEXT,
                        md5 TEXT,
                        file_type TEXT,
                        verdict TEXT,
                        malicious_score REAL,
                        analysis_json TEXT,
                        timestamp TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_file_uploads_session
                    ON file_uploads(session_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS evidence (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        attack_id INTEGER,
                        evidence_type TEXT,
                        data_json TEXT,
                        hash TEXT,
                        created_at TEXT
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_evidence_attack
                    ON evidence(attack_id)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT,
                        level TEXT,
                        source TEXT,
                        message TEXT,
                        data_json TEXT,
                        acknowledged INTEGER DEFAULT 0
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
                    ON alerts(timestamp DESC)
                """)
                conn.commit()
            finally:
                conn.close()

    def insert_attack(
        self,
        service: str,
        session_id: str,
        src_ip: str,
        src_port: int,
        username: Optional[str] = None,
        password: Optional[str] = None,
        payload: Optional[str] = None,
        request_path: Optional[str] = None,
        user_agent: Optional[str] = None,
        raw_data: Optional[str] = None,
    ) -> int:
        """Insert a new attack record.

        Args:
            service: Service name (e.g., 'SSH', 'HTTP').
            session_id: Unique session identifier.
            src_ip: Attacker source IP.
            src_port: Attacker source port.
            username: Attempted username.
            password: Attempted password.
            payload: Command payload or raw data.
            request_path: HTTP request path.
            user_agent: HTTP User-Agent.
            raw_data: Any additional raw data.

        Returns:
            The row ID of the new record.
        """
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO attacks
                    (timestamp, service, session_id, src_ip, src_port,
                     username, password, payload, request_path,
                     user_agent, raw_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        timestamp,
                        service,
                        session_id,
                        src_ip,
                        src_port,
                        username or "",
                        password or "",
                        payload or "",
                        request_path or "",
                        user_agent or "",
                        raw_data or "",
                    ),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_recent_attacks(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return the most recent attack records.

        Args:
            limit: Maximum number of records to return.

        Returns:
            A list of attack record dictionaries (most recent first).
        """
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                cursor = conn.execute(
                    "SELECT * FROM attacks ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
                return [dict(row) for row in cursor.fetchall()]
            finally:
                conn.close()

    def get_attack(self, attack_id: int) -> Optional[Dict[str, Any]]:
        """Return a single attack record by ID.

        Args:
            attack_id: The attack record ID.

        Returns:
            Attack dictionary or None if not found.
        """
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                cursor = conn.execute(
                    "SELECT * FROM attacks WHERE id = ?", (attack_id,)
                )
                row = cursor.fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def search_attacks(
        self,
        query: str = "",
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Search and filter attack records with pagination.

        Args:
            query: Free-text search term.
            filters: Dict of column -> value for exact matching.
            limit: Max results to return.
            offset: Row offset for pagination.

        Returns:
            Tuple of (results list, total count).
        """
        filters = filters or {}
        conditions: List[str] = []
        params: List[Any] = []

        if query:
            conditions.append(
                "(src_ip LIKE ? OR username LIKE ? OR payload LIKE ? "
                "OR request_path LIKE ? OR raw_data LIKE ?)"
            )
            like = f"%{query}%"
            params.extend([like] * 5)

        for col, val in filters.items():
            if val is not None and val != "":
                conditions.append(f"{col} = ?")
                params.append(val)

        where = ""
        if conditions:
            where = "WHERE " + " AND ".join(conditions)

        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                count_row = conn.execute(
                    f"SELECT COUNT(*) as c FROM attacks {where}", params
                ).fetchone()
                total = count_row["c"] if count_row else 0

                cursor = conn.execute(
                    f"SELECT * FROM attacks {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                    params + [limit, offset],
                )
                results = [dict(row) for row in cursor.fetchall()]
                return results, total
            finally:
                conn.close()

    def get_statistics(self) -> Dict[str, Any]:
        """Return aggregate statistics from the database.

        Returns:
            A dictionary with total count, per-service counts,
            top attacker IPs, and recent activity.
        """
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                total = conn.execute("SELECT COUNT(*) as c FROM attacks").fetchone()["c"]
                total_sessions = conn.execute("SELECT COUNT(*) as c FROM sessions").fetchone()["c"]
                total_commands = conn.execute("SELECT COUNT(*) as c FROM commands").fetchone()["c"]
                total_iocs = conn.execute("SELECT COUNT(*) as c FROM iocs").fetchone()["c"]
                total_alerts = conn.execute("SELECT COUNT(*) as c FROM alerts").fetchone()["c"]
                active_sessions = conn.execute(
                    "SELECT COUNT(*) as c FROM sessions WHERE status='active'"
                ).fetchone()["c"]
                total_canary_tokens = conn.execute("SELECT COUNT(*) as c FROM canary_tokens").fetchone()["c"]
                triggered_tokens = conn.execute(
                    "SELECT COUNT(*) as c FROM canary_tokens WHERE triggered=1"
                ).fetchone()["c"]
                total_uploads = conn.execute("SELECT COUNT(*) as c FROM file_uploads").fetchone()["c"]
                total_campaigns = conn.execute("SELECT COUNT(*) as c FROM campaigns").fetchone()["c"]

                by_service = {
                    row["service"]: row["c"]
                    for row in conn.execute(
                        "SELECT service, COUNT(*) as c FROM attacks GROUP BY service ORDER BY c DESC"
                    ).fetchall()
                }

                top_ips = [
                    (row["src_ip"], row["c"])
                    for row in conn.execute(
                        "SELECT src_ip, COUNT(*) as c FROM attacks GROUP BY src_ip ORDER BY c DESC LIMIT 10"
                    ).fetchall()
                ]

                recent = conn.execute(
                    "SELECT timestamp, service, src_ip, username FROM attacks ORDER BY id DESC LIMIT 20"
                ).fetchall()

                alerts_by_level = {
                    row["level"]: row["c"]
                    for row in conn.execute(
                        "SELECT level, COUNT(*) as c FROM alerts GROUP BY level"
                    ).fetchall()
                }

                iocs_by_type = {
                    row["ioc_type"]: row["c"]
                    for row in conn.execute(
                        "SELECT ioc_type, COUNT(*) as c FROM iocs GROUP BY ioc_type"
                    ).fetchall()
                }

                return {
                    "total_attacks": total,
                    "total_sessions": total_sessions,
                    "total_commands": total_commands,
                    "total_iocs": total_iocs,
                    "total_alerts": total_alerts,
                    "active_sessions": active_sessions,
                    "total_canary_tokens": total_canary_tokens,
                    "triggered_tokens": triggered_tokens,
                    "total_uploads": total_uploads,
                    "total_campaigns": total_campaigns,
                    "by_service": by_service,
                    "top_ips": top_ips,
                    "recent": [dict(r) for r in recent],
                    "alerts_by_level": alerts_by_level,
                    "iocs_by_type": iocs_by_type,
                }
            finally:
                conn.close()

    def get_dashboard_data(self) -> Dict[str, Any]:
        """Return comprehensive data for the SOC dashboard.

        Returns:
            Dict with all dashboard data sections.
        """
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                recent_attacks = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM attacks ORDER BY id DESC LIMIT 50"
                    ).fetchall()
                ]
                active_sessions = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM sessions WHERE status='active' ORDER BY start_time DESC"
                    ).fetchall()
                ]
                recent_alerts = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM alerts ORDER BY id DESC LIMIT 50"
                    ).fetchall()
                ]
                unacked_alerts = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM alerts WHERE acknowledged=0 ORDER BY id DESC"
                    ).fetchall()
                ]
                recent_iocs = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM iocs ORDER BY id DESC LIMIT 50"
                    ).fetchall()
                ]
                critical_alerts = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM alerts WHERE level='critical' AND acknowledged=0 ORDER BY id DESC"
                    ).fetchall()
                ]
                recent_uploads = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM file_uploads ORDER BY id DESC LIMIT 20"
                    ).fetchall()
                ]
                recent_commands = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM commands ORDER BY id DESC LIMIT 50"
                    ).fetchall()
                ]
                campaigns_data = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM campaigns ORDER BY id DESC"
                    ).fetchall()
                ]
                triggered_tokens = [
                    dict(row)
                    for row in conn.execute(
                        "SELECT * FROM canary_tokens WHERE triggered=1 ORDER BY id DESC"
                    ).fetchall()
                ]
                top_threats = [
                    dict(row)
                    for row in conn.execute("""
                        SELECT a.*, ts.overall_score, ts.severity as threat_severity,
                               ts.confidence, ts.recommendation
                        FROM attacks a
                        JOIN threat_scores ts ON ts.attack_id = a.id
                        ORDER BY ts.overall_score DESC
                        LIMIT 20
                    """).fetchall()
                ]
                return {
                    "recent_attacks": recent_attacks,
                    "active_sessions": active_sessions,
                    "recent_alerts": recent_alerts,
                    "unacknowledged_alerts": unacked_alerts,
                    "recent_iocs": recent_iocs,
                    "critical_alerts": critical_alerts,
                    "recent_uploads": recent_uploads,
                    "recent_commands": recent_commands,
                    "campaigns": campaigns_data,
                    "triggered_tokens": triggered_tokens,
                    "top_threats": top_threats,
                    "statistics": self._get_statistics_internal(conn),
                }
            finally:
                conn.close()

    def _get_statistics_internal(self, conn: sqlite3.Connection) -> Dict[str, Any]:
        total = conn.execute("SELECT COUNT(*) as c FROM attacks").fetchone()["c"]
        by_service = {
            row["service"]: row["c"]
            for row in conn.execute(
                "SELECT service, COUNT(*) as c FROM attacks GROUP BY service ORDER BY c DESC"
            ).fetchall()
        }
        top_ips = [
            (row["src_ip"], row["c"])
            for row in conn.execute(
                "SELECT src_ip, COUNT(*) as c FROM attacks GROUP BY src_ip ORDER BY c DESC LIMIT 10"
            ).fetchall()
        ]
        recent = conn.execute(
            "SELECT timestamp, service, src_ip, username FROM attacks ORDER BY id DESC LIMIT 20"
        ).fetchall()
        return {
            "total_attacks": total,
            "by_service": by_service,
            "top_ips": top_ips,
            "recent": [dict(r) for r in recent],
        }

    def clear(self) -> None:
        """Delete all records from all tables."""
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                tables = [
                    "attacks", "sessions", "commands", "iocs",
                    "mitre_ttps", "classifications", "threat_scores",
                    "fingerprints", "campaigns", "campaign_attacks",
                    "canary_tokens", "token_triggers", "file_uploads",
                    "evidence", "alerts",
                ]
                for table in tables:
                    conn.execute(f"DELETE FROM {table}")
                conn.commit()
            finally:
                conn.close()

    def get_attacks_over_time(self) -> List[Dict[str, Any]]:
        """Return attack counts grouped by hour for time-series charts.

        Returns:
            List of {timestamp, count} dicts.
        """
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute("""
                    SELECT substr(timestamp, 1, 16) as ts, COUNT(*) as c
                    FROM attacks
                    GROUP BY ts
                    ORDER BY ts ASC
                    LIMIT 200
                """)
                return [{"timestamp": row[0], "count": row[1]} for row in cursor.fetchall()]
            finally:
                conn.close()

    @property
    def attack_count(self) -> int:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                return conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
            finally:
                conn.close()

    # ── Session Methods ──────────────────────────────────────────────

    def insert_session(self, session_data: dict) -> str:
        session_id = session_data.get("id", "")
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    """INSERT OR IGNORE INTO sessions
                    (id, service, src_ip, src_port, username, start_time,
                     end_time, duration, command_count, status, data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        session_id,
                        session_data.get("service", ""),
                        session_data.get("src_ip", ""),
                        session_data.get("src_port", 0),
                        session_data.get("username", ""),
                        session_data.get("start_time", ""),
                        session_data.get("end_time", ""),
                        session_data.get("duration", 0.0),
                        session_data.get("command_count", 0),
                        session_data.get("status", "active"),
                        json.dumps(session_data.get("data", {})),
                    ),
                )
                conn.commit()
                return session_id
            finally:
                conn.close()

    def update_session(self, session_id: str, **updates) -> None:
        allowed = {"end_time", "duration", "command_count", "status", "username", "data"}
        filtered = {k: v for k, v in updates.items() if k in allowed}
        if not filtered:
            return
        if "data" in filtered:
            filtered["data"] = json.dumps(filtered["data"]) if isinstance(filtered["data"], dict) else filtered["data"]
        set_clause = ", ".join(f"{k} = ?" for k in filtered)
        values = list(filtered.values()) + [session_id]
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    f"UPDATE sessions SET {set_clause} WHERE id = ?", values
                )
                conn.commit()
            finally:
                conn.close()

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT * FROM sessions WHERE id = ?", (session_id,)
                ).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def get_active_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM sessions WHERE status='active' ORDER BY start_time DESC"
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── Command Methods ─────────────────────────────────────────────

    def insert_command(
        self,
        session_id: str,
        command: str,
        output: str = "",
        duration_ms: int = 0,
        cwd: str = "",
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO commands
                    (session_id, timestamp, command, output, duration_ms, working_directory)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (session_id, timestamp, command, output, duration_ms, cwd),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_session_commands(self, session_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM commands WHERE session_id = ? ORDER BY id ASC",
                    (session_id,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── IOC Methods ─────────────────────────────────────────────────

    def insert_ioc(
        self,
        attack_id: int,
        session_id: str,
        ioc_type: str,
        value: str,
        severity: str = "medium",
        context: str = "",
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO iocs
                    (attack_id, session_id, ioc_type, value, severity, context, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (attack_id, session_id, ioc_type, value, severity, context, timestamp),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_iocs(
        self,
        attack_id: Optional[int] = None,
        session_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                if attack_id is not None:
                    rows = conn.execute(
                        "SELECT * FROM iocs WHERE attack_id = ? ORDER BY id DESC", (attack_id,)
                    ).fetchall()
                elif session_id is not None:
                    rows = conn.execute(
                        "SELECT * FROM iocs WHERE session_id = ? ORDER BY id DESC", (session_id,)
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM iocs ORDER BY id DESC LIMIT 200"
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── MITRE ATT&CK Methods ────────────────────────────────────────

    def insert_mitre_ttp(
        self,
        attack_id: int,
        technique_id: str,
        technique_name: str,
        tactic: str,
        confidence: float = 0.0,
    ) -> int:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO mitre_ttps
                    (attack_id, technique_id, technique_name, tactic, confidence)
                    VALUES (?, ?, ?, ?, ?)""",
                    (attack_id, technique_id, technique_name, tactic, confidence),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_attack_mitre_ttps(self, attack_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM mitre_ttps WHERE attack_id = ?", (attack_id,)
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── Classification Methods ──────────────────────────────────────

    def insert_classification(
        self,
        attack_id: int,
        classifier_type: str,
        attack_type: str,
        confidence: float = 0.0,
        severity: str = "medium",
        reasoning: str = "",
    ) -> int:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO classifications
                    (attack_id, classifier_type, attack_type, confidence, severity, reasoning)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (attack_id, classifier_type, attack_type, confidence, severity, reasoning),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_attack_classifications(self, attack_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM classifications WHERE attack_id = ?", (attack_id,)
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── Threat Score Methods ────────────────────────────────────────

    def insert_threat_score(
        self,
        attack_id: int,
        overall_score: int,
        severity: str = "medium",
        confidence: float = 0.0,
        recommendation: str = "",
        factors: Optional[Dict[str, Any]] = None,
    ) -> int:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO threat_scores
                    (attack_id, overall_score, severity, confidence, recommendation, factors_json)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        attack_id,
                        overall_score,
                        severity,
                        confidence,
                        recommendation,
                        json.dumps(factors or {}),
                    ),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_attack_threat_score(self, attack_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT * FROM threat_scores WHERE attack_id = ? ORDER BY id DESC LIMIT 1",
                    (attack_id,),
                ).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    # ── Fingerprint Methods ─────────────────────────────────────────

    def insert_fingerprint(
        self,
        session_id: str,
        fingerprint_id: str,
        fingerprint_json: str = "",
        skill_level: str = "unknown",
        automation_score: float = 0.0,
    ) -> int:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO fingerprints
                    (session_id, fingerprint_id, fingerprint_json, skill_level, automation_score)
                    VALUES (?, ?, ?, ?, ?)""",
                    (session_id, fingerprint_id, fingerprint_json, skill_level, automation_score),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_fingerprint(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute(
                    "SELECT * FROM fingerprints WHERE session_id = ? ORDER BY id DESC LIMIT 1",
                    (session_id,),
                ).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    # ── Campaign Methods ────────────────────────────────────────────

    def insert_campaign(self, campaign_data: dict) -> str:
        campaign_id = campaign_data.get("campaign_id", "")
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    """INSERT OR IGNORE INTO campaigns
                    (campaign_id, data_json, created_at)
                    VALUES (?, ?, ?)""",
                    (
                        campaign_id,
                        json.dumps(campaign_data.get("data", {})),
                        campaign_data.get("created_at", datetime.now(timezone.utc).isoformat()),
                    ),
                )
                conn.commit()
                return campaign_id
            finally:
                conn.close()

    def add_attack_to_campaign(self, campaign_id: str, attack_id: int) -> None:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO campaign_attacks (campaign_id, attack_id) VALUES (?, ?)",
                    (campaign_id, attack_id),
                )
                conn.commit()
            finally:
                conn.close()

    def get_campaigns(self) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT c.*, ca.attack_id FROM campaigns c LEFT JOIN campaign_attacks ca ON ca.campaign_id = c.campaign_id ORDER BY c.id DESC"
                ).fetchall()
                campaigns_map: Dict[str, Dict[str, Any]] = {}
                for row in rows:
                    cid = row["campaign_id"]
                    if cid not in campaigns_map:
                        campaigns_map[cid] = {
                            "campaign_id": cid,
                            "data": json.loads(row["data_json"]) if row["data_json"] else {},
                            "created_at": row["created_at"],
                            "attack_ids": [],
                        }
                    if row["attack_id"] is not None:
                        campaigns_map[cid]["attack_ids"].append(row["attack_id"])
                return list(campaigns_map.values())
            finally:
                conn.close()

    # ── Canary Token Methods ────────────────────────────────────────

    def insert_canary_token(self, token_data: dict) -> str:
        token_id = token_data.get("token_id", "")
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    """INSERT OR IGNORE INTO canary_tokens
                    (token_id, token_type, name, token_value, created_at, triggered, trigger_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        token_id,
                        token_data.get("token_type", ""),
                        token_data.get("name", ""),
                        token_data.get("token_value", ""),
                        token_data.get("created_at", datetime.now(timezone.utc).isoformat()),
                        token_data.get("triggered", 0),
                        token_data.get("trigger_count", 0),
                    ),
                )
                conn.commit()
                return token_id
            finally:
                conn.close()

    def update_canary_token(
        self, token_id: str, triggered: int = 0, trigger_count: int = 0
    ) -> None:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    "UPDATE canary_tokens SET triggered = ?, trigger_count = ? WHERE token_id = ?",
                    (triggered, trigger_count, token_id),
                )
                conn.commit()
            finally:
                conn.close()

    def get_canary_tokens(self, triggered_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                if triggered_only:
                    rows = conn.execute(
                        "SELECT * FROM canary_tokens WHERE triggered=1 ORDER BY id DESC"
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM canary_tokens ORDER BY id DESC"
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def insert_token_trigger(
        self, token_id: str, source_ip: str = "", user_agent: str = ""
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO token_triggers
                    (token_id, triggered_at, source_ip, user_agent)
                    VALUES (?, ?, ?, ?)""",
                    (token_id, timestamp, source_ip, user_agent),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_token_triggers(self, token_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM token_triggers WHERE token_id = ? ORDER BY id DESC",
                    (token_id,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── File Upload Methods ─────────────────────────────────────────

    def insert_file_upload(self, upload_data: dict) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO file_uploads
                    (session_id, filename, size, sha256, md5, file_type,
                     verdict, malicious_score, analysis_json, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        upload_data.get("session_id", ""),
                        upload_data.get("filename", ""),
                        upload_data.get("size", 0),
                        upload_data.get("sha256", ""),
                        upload_data.get("md5", ""),
                        upload_data.get("file_type", ""),
                        upload_data.get("verdict", ""),
                        upload_data.get("malicious_score", 0.0),
                        json.dumps(upload_data.get("analysis", {})),
                        upload_data.get("timestamp", timestamp),
                    ),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_file_uploads(
        self, session_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                if session_id:
                    rows = conn.execute(
                        "SELECT * FROM file_uploads WHERE session_id = ? ORDER BY id DESC",
                        (session_id,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM file_uploads ORDER BY id DESC"
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── Evidence Methods ────────────────────────────────────────────

    def insert_evidence(
        self,
        attack_id: int,
        evidence_type: str,
        data_json: str = "",
        hash_value: str = "",
    ) -> int:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO evidence
                    (attack_id, evidence_type, data_json, hash, created_at)
                    VALUES (?, ?, ?, ?, ?)""",
                    (attack_id, evidence_type, data_json, hash_value, created_at),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_evidence(self, attack_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM evidence WHERE attack_id = ? ORDER BY id DESC",
                    (attack_id,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    # ── Alert Methods ───────────────────────────────────────────────

    def insert_alert(
        self,
        level: str,
        source: str,
        message: str,
        data_json: str = "{}",
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                cursor = conn.execute(
                    """INSERT INTO alerts
                    (timestamp, level, source, message, data_json)
                    VALUES (?, ?, ?, ?, ?)""",
                    (timestamp, level, source, message, data_json),
                )
                conn.commit()
                return cursor.lastrowid or 0
            finally:
                conn.close()

    def get_alerts(
        self, limit: int = 100, unacknowledged_only: bool = False
    ) -> List[Dict[str, Any]]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                if unacknowledged_only:
                    rows = conn.execute(
                        "SELECT * FROM alerts WHERE acknowledged=0 ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def acknowledge_alert(self, alert_id: int) -> None:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                conn.execute(
                    "UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,)
                )
                conn.commit()
            finally:
                conn.close()

    # ── Bulk Insert Methods ─────────────────────────────────────────

    def bulk_insert_attacks(self, records: List[Dict[str, Any]]) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                data = []
                for r in records:
                    data.append((
                        r.get("timestamp", timestamp),
                        r.get("service", ""),
                        r.get("session_id", ""),
                        r.get("src_ip", ""),
                        r.get("src_port", 0),
                        r.get("username", ""),
                        r.get("password", ""),
                        r.get("payload", ""),
                        r.get("request_path", ""),
                        r.get("user_agent", ""),
                        r.get("raw_data", ""),
                    ))
                conn.executemany(
                    """INSERT INTO attacks
                    (timestamp, service, session_id, src_ip, src_port,
                     username, password, payload, request_path,
                     user_agent, raw_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    data,
                )
                conn.commit()
                return len(data)
            finally:
                conn.close()

    def bulk_insert_iocs(self, records: List[Dict[str, Any]]) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                data = []
                for r in records:
                    data.append((
                        r.get("attack_id", 0),
                        r.get("session_id", ""),
                        r.get("ioc_type", ""),
                        r.get("value", ""),
                        r.get("severity", "medium"),
                        r.get("context", ""),
                        r.get("timestamp", timestamp),
                    ))
                conn.executemany(
                    """INSERT INTO iocs
                    (attack_id, session_id, ioc_type, value, severity, context, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    data,
                )
                conn.commit()
                return len(data)
            finally:
                conn.close()

    def bulk_insert_alerts(self, records: List[Dict[str, Any]]) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = sqlite3.connect(str(self.db_path))
            try:
                data = []
                for r in records:
                    data.append((
                        r.get("timestamp", timestamp),
                        r.get("level", "info"),
                        r.get("source", ""),
                        r.get("message", ""),
                        json.dumps(r.get("data", {})),
                    ))
                conn.executemany(
                    """INSERT INTO alerts
                    (timestamp, level, source, message, data_json)
                    VALUES (?, ?, ?, ?, ?)""",
                    data,
                )
                conn.commit()
                return len(data)
            finally:
                conn.close()
