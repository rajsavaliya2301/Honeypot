from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SEVERITY_KEYWORDS: Dict[str, int] = {
    "admin": 2, "root": 2, "administrator": 2, "sa": 2,
    "password": 1, "123456": 1, "qwerty": 1, "letmein": 1,
    "toor": 2, "ubnt": 1, "support": 1,
}

PAYLOAD_KEYWORDS: Dict[str, int] = {
    "wget": 2, "curl": 2, "/etc/passwd": 3, "cat /etc/shadow": 4,
    "chmod": 2, "sudo": 2, "apt-get": 1, "yum": 1,
    "bash -i": 3, "/dev/tcp": 4, "exec": 2, "system(": 2,
    "eval": 2, "base64": 2, "python -c": 2, "perl -e": 2,
    "drop table": 4, "union select": 4, "';": 2,
    "../../": 2, "..\\..\\": 2, "cmd.exe": 2, "powershell": 2,
}

SEVERITY_NAMES = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def score_attack(service: str, username: str = "", password: str = "",
                 payload: str = "", src_ip: str = "") -> Dict[str, Any]:
    score = 1
    reasons = []

    if service.upper() in ("SSH", "TELNET"):
        score += 1
        reasons.append(f"high-value service ({service})")

    ul = username.lower()
    pl = password.lower()
    for kw, pts in SEVERITY_KEYWORDS.items():
        if kw in ul or kw in pl:
            score += pts
            reasons.append(f"keyword:'{kw}'")

    for kw, pts in PAYLOAD_KEYWORDS.items():
        if kw in payload.lower():
            score += pts
            reasons.append(f"payload:'{kw}'")

    if src_ip and not src_ip.startswith(("127.", "10.", "192.168.", "172.16.")):
        score += 1
        reasons.append("external IP")

    score = min(score, 4)
    return {
        "severity": score,
        "severity_label": SEVERITY_NAMES.get(score, "UNKNOWN"),
        "reasons": reasons,
    }


class ReportGenerator:
    def __init__(self, db_path: Path) -> None:
        from honeypot.database import AttackDatabase
        self.db = AttackDatabase(db_path)

    def to_csv(self, output_path: Path, limit: int = 1000) -> Path:
        attacks = self.db.get_recent_attacks(limit)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            if not attacks:
                f.write("timestamp,service,src_ip,src_port,username,password,payload,severity\n")
                return output_path
            writer = csv.DictWriter(f, fieldnames=list(attacks[0].keys()) + ["severity_label"])
            writer.writeheader()
            for a in attacks:
                s = score_attack(
                    service=a.get("service", ""),
                    username=a.get("username", ""),
                    password=a.get("password", ""),
                    payload=a.get("payload", ""),
                    src_ip=a.get("src_ip", ""),
                )
                a["severity_label"] = s["severity_label"]
                writer.writerow(a)
        return output_path

    def to_json(self, output_path: Path, limit: int = 1000) -> Path:
        attacks = self.db.get_recent_attacks(limit)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        enriched = []
        for a in attacks:
            s = score_attack(
                service=a.get("service", ""),
                username=a.get("username", ""),
                password=a.get("password", ""),
                payload=a.get("payload", ""),
                src_ip=a.get("src_ip", ""),
            )
            a["severity"] = s["severity"]
            a["severity_label"] = s["severity_label"]
            enriched.append(a)
        output_path.write_text(json.dumps(enriched, indent=2), encoding="utf-8")
        return output_path
