from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4


# ──────────────────────────────────────────────────────────────────────
# 1. MITRE ATT&CK Mapping
# ──────────────────────────────────────────────────────────────────────

class MitreAttackMapper:
    """Map honeypot events to MITRE ATT&CK techniques.

    Provides multiple mapping entry points (login, command, HTTP, raw)
    and query methods over the technique catalog.
    """

    _TECHNIQUES: Dict[str, Dict[str, Any]] = {
        # Initial Access
        "T1078": {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "initial_access",
            "description": "Adversary uses legitimate credentials to authenticate.",
            "severity": "medium",
            "indicators": ["known_default_cred", "admin_login"],
        },
        "T1190": {
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "initial_access",
            "description": "Exploitation of a software vulnerability in a public-facing service.",
            "severity": "critical",
            "indicators": ["suspicious_http_path", "sql_injection", "path_traversal"],
        },
        "T1133": {
            "technique_id": "T1133",
            "technique_name": "External Remote Services",
            "tactic": "initial_access",
            "description": "Access via externally exposed remote services (SSH, Telnet, FTP).",
            "severity": "high",
            "indicators": ["external_ip", "remote_auth_attempt"],
        },
        # Execution
        "T1059": {
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "tactic": "execution",
            "description": "Using shell or scripting interpreters to execute commands.",
            "severity": "high",
            "indicators": ["shell_command", "script_execution"],
        },
        "T1204": {
            "technique_id": "T1204",
            "technique_name": "User Execution",
            "tactic": "execution",
            "description": "Relies on user action to execute malicious payload.",
            "severity": "medium",
            "indicators": ["downloaded_file", "clicked_link"],
        },
        "T1053": {
            "technique_id": "T1053",
            "technique_name": "Scheduled Task / Job",
            "tactic": "execution",
            "description": "Scheduling a task or job for code execution.",
            "severity": "medium",
            "indicators": ["cron", "schtasks", "at_command"],
        },
        # Persistence
        "T1098": {
            "technique_id": "T1098",
            "technique_name": "Account Manipulation",
            "tactic": "persistence",
            "description": "Creating or modifying accounts to maintain access.",
            "severity": "high",
            "indicators": ["useradd", "usermod", "net_user"],
        },
        "T1136": {
            "technique_id": "T1136",
            "technique_name": "Create Account",
            "tactic": "persistence",
            "description": "Creating a new local or domain account.",
            "severity": "high",
            "indicators": ["create_user", "adduser"],
        },
        # Privilege Escalation
        "T1548": {
            "technique_id": "T1548",
            "technique_name": "Abuse Elevation Control Mechanism",
            "tactic": "privilege_escalation",
            "description": "Bypassing or abusing elevation controls like sudo or setuid.",
            "severity": "high",
            "indicators": ["sudo", "setuid", "chmod_4777"],
        },
        "T1055": {
            "technique_id": "T1055",
            "technique_name": "Process Injection",
            "tactic": "privilege_escalation",
            "description": "Injecting code into a running process.",
            "severity": "critical",
            "indicators": ["inject", "ptrace", "dll_injection"],
        },
        # Defense Evasion
        "T1027": {
            "technique_id": "T1027",
            "technique_name": "Obfuscated Files or Information",
            "tactic": "defense_evasion",
            "description": "Obfuscating files or data to evade analysis.",
            "severity": "medium",
            "indicators": ["base64", "encoded_command", "hidden_file"],
        },
        "T1070": {
            "technique_id": "T1070",
            "technique_name": "Indicator Removal",
            "tactic": "defense_evasion",
            "description": "Deleting or modifying logs and artifacts.",
            "severity": "high",
            "indicators": ["rm_log", "history_clear", "journalctl_clear"],
        },
        "T1036": {
            "technique_id": "T1036",
            "technique_name": "Masquerading",
            "tactic": "defense_evasion",
            "description": "Renaming or otherwise masquerading tools to evade detection.",
            "severity": "medium",
            "indicators": ["renamed_tool", "fake_process_name"],
        },
        # Credential Access
        "T1110": {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "credential_access",
            "description": "Repeated authentication attempts with many passwords.",
            "severity": "high",
            "indicators": ["multiple_passwords", "high_frequency_auth"],
        },
        "T1552": {
            "technique_id": "T1552",
            "technique_name": "Unsecured Credentials",
            "tactic": "credential_access",
            "description": "Extracting credentials from files or memory.",
            "severity": "high",
            "indicators": ["cat_shadow", "grep_password", "credential_file_access"],
        },
        "T1056": {
            "technique_id": "T1056",
            "technique_name": "Input Capture",
            "tactic": "credential_access",
            "description": "Capturing user input via keylogging or prompt spoofing.",
            "severity": "high",
            "indicators": ["keylogger", "spoof_prompt"],
        },
        # Discovery
        "T1082": {
            "technique_id": "T1082",
            "technique_name": "System Information Discovery",
            "tactic": "discovery",
            "description": "Collecting OS and hardware details.",
            "severity": "low",
            "indicators": ["uname", "systeminfo", "hostname"],
        },
        "T1033": {
            "technique_id": "T1033",
            "technique_name": "System Owner / User Discovery",
            "tactic": "discovery",
            "description": "Identifying the currently logged-in user.",
            "severity": "low",
            "indicators": ["whoami", "id", "logname"],
        },
        "T1087": {
            "technique_id": "T1087",
            "technique_name": "Account Discovery",
            "tactic": "discovery",
            "description": "Enumerating user accounts.",
            "severity": "low",
            "indicators": ["cat_passwd", "net_user", "ls_home"],
        },
        # Lateral Movement
        "T1021": {
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "tactic": "lateral_movement",
            "description": "Using remote services like SSH, RDP, or SMB to move laterally.",
            "severity": "high",
            "indicators": ["ssh_session", "rdp_attempt"],
        },
        "T1570": {
            "technique_id": "T1570",
            "technique_name": "Lateral Tool Transfer",
            "tactic": "lateral_movement",
            "description": "Transferring tools between systems.",
            "severity": "medium",
            "indicators": ["scp", "wget", "ftp_transfer"],
        },
        # Collection
        "T1005": {
            "technique_id": "T1005",
            "technique_name": "Data from Local System",
            "tactic": "collection",
            "description": "Accessing files on the local system.",
            "severity": "medium",
            "indicators": ["file_access", "cat_sensitive"],
        },
        "T1039": {
            "technique_id": "T1039",
            "technique_name": "Automated Collection",
            "tactic": "collection",
            "description": "Scripted or tool-based data collection.",
            "severity": "medium",
            "indicators": ["tarball", "zip_collection", "automated_copy"],
        },
        # Command and Control
        "T1071": {
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "tactic": "command_and_control",
            "description": "Using standard application-layer protocols for C2.",
            "severity": "high",
            "indicators": ["http_c2", "dns_tunnel", "icmp_tunnel"],
        },
        "T1573": {
            "technique_id": "T1573",
            "technique_name": "Encrypted Channel",
            "tactic": "command_and_control",
            "description": "Using encrypted channels for C2 communication.",
            "severity": "high",
            "indicators": ["tls_c2", "https_beacon"],
        },
    }

    # Weighted indicator matching for techniques
    _INDICATOR_MAP: Dict[str, List[str]] = {
        "admin_login": ["T1078"],
        "default_cred": ["T1078"],
        "sql_injection": ["T1190"],
        "path_traversal": ["T1190"],
        "remote_auth": ["T1133"],
        "shell_cmd": ["T1059"],
        "script_exec": ["T1059"],
        "download": ["T1204", "T1570"],
        "scheduled_task": ["T1053"],
        "create_user": ["T1098", "T1136"],
        "sudo_use": ["T1548"],
        "chmod": ["T1548"],
        "inject": ["T1055"],
        "encoded": ["T1027"],
        "log_clear": ["T1070"],
        "masquerade": ["T1036"],
        "brute_force": ["T1110"],
        "cred_access": ["T1552", "T1056"],
        "system_info": ["T1082"],
        "user_info": ["T1033"],
        "enum_accounts": ["T1087"],
        "remote_svc": ["T1021"],
        "file_transfer": ["T1570"],
        "data_access": ["T1005"],
        "auto_collect": ["T1039"],
        "c2_proto": ["T1071"],
        "encrypted_c2": ["T1573"],
    }

    def map_from_login(self, username: str, password: str,
                       service: str) -> List[Dict[str, Any]]:
        """Map a login attempt to relevant MITRE techniques.

        Args:
            username: The attempted username.
            password: The attempted password.
            service: Service name (e.g. 'SSH', 'TELNET', 'FTP').

        Returns:
            A list of technique dictionaries.
        """
        results: List[Dict[str, Any]] = []
        indicators: List[str] = []

        indicators.append("remote_auth")
        if service.upper() in ("SSH", "TELNET", "FTP"):
            indicators.append("remote_svc")

        ul = username.lower()
        pl = password.lower()

        if ul in ("admin", "root", "administrator", "sa") or \
           pl in ("password", "123456", "admin", "root", "qwerty"):
            indicators.append("admin_login")
            indicators.append("brute_force")

        if ul in ("admin", "root", "test", "guest", "user"):
            indicators.append("default_cred")

        results = self._resolve_indicators(indicators)
        if not results:
            technique = self._TECHNIQUES.get("T1078", {}).copy()
            technique["confidence"] = 0.3
            results.append(technique)

        return results

    def map_from_command(self, command: str,
                         service: str = "") -> List[Dict[str, Any]]:
        """Map a shell command to MITRE techniques.

        Args:
            command: The command text captured from the session.
            service: Optional service name.

        Returns:
            A list of technique dictionaries with confidence scores.
        """
        results: List[Dict[str, Any]] = []
        indicators: List[str] = []
        cmd_lower = command.lower().strip()

        indicators.append("shell_cmd")

        # Execution
        if re.search(r'(?:^|\||;|&&)\s*(bash|sh|python|perl|ruby|powershell|cmd)\s', cmd_lower):
            indicators.append("script_exec")
        if re.search(r'(wget|curl|fetch|nc|ncat)\s', cmd_lower):
            indicators.append("download")
            indicators.append("file_transfer")
            indicators.append("data_access")
        if re.search(r'(cron|schtasks|at\s|systemd-timer)', cmd_lower):
            indicators.append("scheduled_task")

        # Privilege Escalation
        if re.search(r'\bsudo\b', cmd_lower) or \
           re.search(r'chmod\s+4\d{3}', cmd_lower) or \
           re.search(r'chown\s+root', cmd_lower):
            indicators.append("sudo_use")
        if re.search(r'(inject|ptrace|gdb\s|ld_preload)', cmd_lower):
            indicators.append("inject")

        # Persistence
        if re.search(r'(useradd|adduser|usermod|passwd\s)', cmd_lower):
            indicators.append("create_user")
            indicators.append("sudo_use")

        # Defense Evasion
        if re.search(r'(base64|rot13|hex|xxd|\.encode)', cmd_lower):
            indicators.append("encoded")
        if re.search(r'(rm\s.*log|history\s-c|>/\dev/\null|journalctl.*vacuum)',
                     cmd_lower):
            indicators.append("log_clear")
        if re.search(r'(mv\s.*\s(bin|sbin|lib)|rename)', cmd_lower):
            indicators.append("masquerade")

        # Credential Access
        if re.search(r'(cat\s+/etc/(shadow|passwd)|grep\s+pass|cred|secret)',
                     cmd_lower):
            indicators.append("cred_access")
            indicators.append("data_access")

        # Discovery
        if re.search(r'(uname|hostname|systeminfo|lsb_release|cat\s+/proc/)',
                     cmd_lower):
            indicators.append("system_info")
        if re.search(r'(whoami|id|logname|w\s|who\s)', cmd_lower):
            indicators.append("user_info")
        if re.search(r'(cat\s+/etc/passwd|getent\s+passwd|net\s+user)', cmd_lower):
            indicators.append("enum_accounts")

        # Collection
        if re.search(r'(tar\s|zip\s|gzip\s|rsync)', cmd_lower):
            indicators.append("auto_collect")

        # C2
        if re.search(r'(/dev/tcp/|/dev/udp/|ncat|socat|reverse|callback)',
                     cmd_lower):
            indicators.append("c2_proto")
        if re.search(r'(openssl\s+s_client|ssh\s+-R|nc\s+-e)', cmd_lower):
            indicators.append("encrypted_c2")

        results = self._resolve_indicators(indicators)
        if not results:
            technique = self._TECHNIQUES.get("T1059", {}).copy()
            technique["confidence"] = 0.3
            results.append(technique)

        return results

    def map_from_http(self, method: str, path: str,
                      data: str = "") -> List[Dict[str, Any]]:
        """Map an HTTP request to MITRE techniques.

        Args:
            method: HTTP method (GET, POST, etc.).
            path: The request path.
            data: Optional request body.

        Returns:
            A list of technique dictionaries.
        """
        results: List[Dict[str, Any]] = []
        indicators: List[str] = []
        path_lower = path.lower()
        data_lower = data.lower()

        indicators.append("shell_cmd")

        if re.search(r'(select|union|drop|insert|delete|--|\' or |1=1)',
                     data_lower) or \
           re.search(r'(select|union|drop|insert|delete|--|\' or |1=1)',
                     path_lower):
            indicators.append("sql_injection")
            indicators.append("data_access")

        if re.search(r'(<script|onerror=|onload=|javascript:|alert\s*\()',
                     data_lower) or \
           re.search(r'(<script|onerror=|onload=|javascript:)', path_lower):
            indicators.append("sql_injection")

        if re.search(r'(\.\./|\.\.\\|%2e%2e/|%2e%2e\\)', path_lower) or \
           re.search(r'(\.\./|\.\.\\|%2e%2e/|%2e%2e\\)', data_lower):
            indicators.append("path_traversal")
            indicators.append("data_access")

        if re.search(r'(wget|curl|include\s*=\s*http)', data_lower):
            indicators.append("download")

        if re.search(r'(cmd=|exec=|system\(|passthru|shell_exec|`.*`)',
                     data_lower):
            indicators.append("script_exec")

        if re.search(r'(\.\./|\.\.\\)', path_lower):
            indicators.append("path_traversal")

        if re.search(r'(/proc/|/etc/|/sys/|/boot/)', path_lower):
            indicators.append("system_info")
            indicators.append("data_access")

        results = self._resolve_indicators(indicators)
        if not results:
            technique = self._TECHNIQUES.get("T1190", {}).copy()
            technique["confidence"] = 0.2
            results.append(technique)

        return results

    def map_from_raw(self, raw_data: str,
                     service: str = "") -> List[Dict[str, Any]]:
        """General-purpose mapping from raw data.

        Inspects the raw data for known indicator patterns and delegates
        to the appropriate specialised mapper when the service is known.

        Args:
            raw_data: The raw attack payload.
            service: Optional service identifier.

        Returns:
            A list of technique dictionaries.
        """
        svc_upper = service.upper()
        if svc_upper in ("SSH", "TELNET"):
            return self.map_from_login("", "", service)
        if svc_upper == "HTTP" or svc_upper == "HTTPS":
            return self.map_from_http("GET", raw_data)
        if svc_upper == "FTP":
            lines = raw_data.strip().splitlines()
            for line in lines:
                if line.upper().startswith(("USER ", "PASS ")):
                    return self.map_from_login("", "", service)

        return self.map_from_command(raw_data, service)

    def _resolve_indicators(self, indicators: List[str]) -> List[Dict[str, Any]]:
        """Convert a list of indicator names to deduplicated MITRE techniques.

        Args:
            indicators: List of indicator key strings.

        Returns:
            Deduplicated list of technique dicts with confidence scores.
        """
        seen: set = set()
        results: List[Dict[str, Any]] = []
        for ind in indicators:
            for ttp_id in self._INDICATOR_MAP.get(ind, []):
                if ttp_id not in seen:
                    seen.add(ttp_id)
                    technique = self._TECHNIQUES.get(ttp_id, {}).copy()
                    technique["confidence"] = 0.7
                    results.append(technique)
        return results

    def get_all_techniques(self) -> Dict[str, Dict[str, Any]]:
        """Return the full MITRE ATT&CK technique catalog.

        Returns:
            Dict keyed by technique ID.
        """
        return dict(self._TECHNIQUES)

    def get_techniques_by_tactic(self, tactic: str) -> List[Dict[str, Any]]:
        """Filter the technique catalog by tactic name.

        Args:
            tactic: Tactic name (e.g. 'initial_access', 'execution').

        Returns:
            List of technique dicts matching the tactic.
        """
        return [
            t for t in self._TECHNIQUES.values()
            if t["tactic"] == tactic
        ]

    def get_technique(self, ttp_id: str) -> Optional[Dict[str, Any]]:
        """Return detailed information for a single technique.

        Args:
            ttp_id: The MITRE technique ID (e.g. 'T1110').

        Returns:
            Technique dictionary or None if not found.
        """
        return self._TECHNIQUES.get(ttp_id)


# ──────────────────────────────────────────────────────────────────────
# 2. AI Attack Classification (heuristic / rule-based)
# ──────────────────────────────────────────────────────────────────────

class AttackClassifier:
    """Rule-based attack classifier that simulates AI classification.

    Uses regex patterns and keyword matching to categorise login
    attempts, shell commands, HTTP requests and FTP commands into
    recognised attack types with confidence and severity.
    """

    def __init__(self) -> None:
        self._login_counts: Dict[str, int] = {}
        self._classification_counts: Dict[str, int] = {
            "brute_force": 0,
            "credential_stuffing": 0,
            "default_credential": 0,
            "backdoor_attempt": 0,
            "spray_attack": 0,
            "targeted_attack": 0,
            "reconnaissance": 0,
            "privilege_escalation": 0,
            "lateral_movement": 0,
            "data_exfiltration": 0,
            "persistence": 0,
            "defense_evasion": 0,
            "credential_access": 0,
            "command_and_control": 0,
            "exploitation": 0,
            "sql_injection": 0,
            "xss": 0,
            "path_traversal": 0,
            "remote_file_inclusion": 0,
            "command_injection": 0,
            "directory_enumeration": 0,
            "file_upload_attack": 0,
            "api_abuse": 0,
            "unknown": 0,
        }

    # ── Login classification ──────────────────────────────────────────

    _COMMON_BRUTE_USERS: Tuple[str, ...] = (
        "admin", "root", "administrator", "sa", "oracle", "test",
        "guest", "user", "postgres", "mysql", "pi", "ubnt", "support",
    )

    _COMMON_BRUTE_PASSWORDS: Tuple[str, ...] = (
        "password", "123456", "12345678", "admin", "root", "admin123",
        "password123", "letmein", "qwerty", "welcome", "passw0rd",
        "P@ssw0rd", "toor", "ubnt", "test", "guest", "default",
    )

    def classify_login(self, username: str, password: str,
                       service: str = "") -> Dict[str, Any]:
        """Classify a login attempt.

        Args:
            username: Attempted username.
            password: Attempted password.
            service: Service name.

        Returns:
            Dict with attack_type, confidence, severity and reasoning.
        """
        ul = username.lower().strip()
        pl = password.lower().strip()
        reasons: List[str] = []

        if not ul and not pl:
            return self._result("unknown", 0.1, "low",
                                "Empty credentials provided.")

        # Default credential attempt
        if ul in self._COMMON_BRUTE_USERS and pl in self._COMMON_BRUTE_PASSWORDS:
            reasons.append("Username and password both match common defaults.")
            return self._result("default_credential", 0.9, "high",
                                "; ".join(reasons))

        # Backdoor attempt
        if ul in ("backdoor", "debug", "shell", "test123", "guest"):
            reasons.append(f"Username '{ul}' is a known backdoor user.")
            return self._result("backdoor_attempt", 0.8, "critical",
                                "; ".join(reasons))

        # Targeted attack – single user with many passes
        self._login_counts[ul] = self._login_counts.get(ul, 0) + 1
        if self._login_counts[ul] >= 5:
            reasons.append(
                f"Repeated login attempts for '{ul}' (>={5} times)."
            )
            return self._result("targeted_attack", 0.75, "high",
                                "; ".join(reasons))

        # Spray attack – many different usernames with same password
        if pl and self._login_counts.get(pl, 0) >= 3:
            reasons.append("Same password used with many usernames.")
            return self._result("spray_attack", 0.7, "high",
                                "; ".join(reasons))

        # Brute force
        if pl in self._COMMON_BRUTE_PASSWORDS or \
           re.search(r'^(password|admin|root|test|123)', pl):
            reasons.append("Password matches common brute-force dictionary.")
            return self._result("brute_force", 0.7, "medium",
                                "; ".join(reasons))

        # Credential stuffing – unlikely combo
        if ul in self._COMMON_BRUTE_USERS:
            reasons.append(
                f"Common username '{ul}' with non-obvious password."
            )
            return self._result("credential_stuffing", 0.5, "medium",
                                "; ".join(reasons))

        # Track per-password for spray detection next time
        if pl:
            self._login_counts[pl] = self._login_counts.get(pl, 0) + 1

        return self._result("unknown", 0.2, "low",
                            "Login does not match known patterns.")

    # ── Command classification ────────────────────────────────────────

    _RECON_PATTERNS: List[str] = [
        r'\bwhoami\b', r'\bid\b', r'\bhostname\b', r'\buname\b',
        r'\bcat\s+/etc/passwd\b', r'\bcat\s+/etc/shadow\b',
        r'\blsb_release\b', r'\bifconfig\b', r'\bip\s+a\b',
        r'\bnetstat\b', r'\bps\s+aux\b', r'\bdf\s+h\b',
        r'\bls\s+-la\b', r'\bfind\b', r'\bgetent\b',
        r'\bw\b', r'\bwho\b', r'\blast\b', r'\bcat\s+/proc/',
    ]

    _PRIVESC_PATTERNS: List[str] = [
        r'\bsudo\b', r'\bsu\b', r'\bchmod\s+4\d{3}\b',
        r'\bchmod\s+777\b', r'\bchown\s', r'\bpasswd\b',
        r'\busermod\b', r'\buseradd\b', r'\badduser\b',
        r'\bgpasswd\b', r'\bvisudo\b', r'\bcrontab\b',
    ]

    _LATERAL_PATTERNS: List[str] = [
        r'\bssh\b', r'\brlogin\b', r'\brsh\b', r'\bscp\b',
        r'\brsync\b', r'\bmount\s+-t\s+nfs\b', r'\bsmbclient\b',
        r'\bnet\s+use\b', r'\bftp\b', r'\bsocat\b',
    ]

    _EXFIL_PATTERNS: List[str] = [
        r'\bwget\b', r'\bcurl\b', r'\bnc\b', r'\bnetcat\b',
        r'\bncat\b', r'\bftp\s', r'\bscp\b', r'\brsync\b',
        r'\btar\s', r'\bgzip\s', r'\bzip\s', r'\bbase64\b',
        r'/dev/tcp/', r'/dev/udp/',
    ]

    _PERSISTENCE_PATTERNS: List[str] = [
        r'\buseradd\b', r'\badduser\b', r'\busermod\b',
        r'\bcrontab\b', r'\bat\s', r'\bschtasks\b',
        r'\bsystemctl\s+enable\b', r'\bupdate-rc\.d\b',
        r'\bchkconfig\b', r'\bsshd_config\b',
        r'\bauthorized_keys\b',
    ]

    _DEFENSE_EVASION_PATTERNS: List[str] = [
        r'\brm\s', r'\bhistory\s+-c\b', r'\bunset\s+HISTFILE\b',
        r'\becho\s+>\s+/dev/null', r'\blogout\b', r'\bexit\b',
        r'\bbash\s+-c\b', r'\bexport\s+HISTSIZE=0\b',
        r'\bjournalctl.*vacuum\b', r'\bshred\b', r'\bdd\s',
        r'\bkill\s+-9\b', r'\bpkill\b',
    ]

    _CRED_ACCESS_PATTERNS: List[str] = [
        r'\bcat\s+/etc/shadow\b', r'\bcat\s+/etc/passwd\b',
        r'\bgrep\s+.*pass', r'\bgrep\s+.*cred',
        r'\bstrings\b', r'\bmimikatz\b',
        r'\bsekurlsa\b', r'\bwce\.exe\b',
        r'\breg\s+save\b.*sam',
    ]

    _C2_PATTERNS: List[str] = [
        r'/dev/tcp/', r'/dev/udp/',
        r'\bnc\s+-e\b', r'\bncat\s+-e\b',
        r'\bsocat\s+', r'\breverse_shell\b',
        r'\bbash\s+-i\b', r'\bpython\s+-c\b.*socket',
        r'\bperl\s+-e\b.*socket', r'\bopenssl\s+s_client\b',
    ]

    _EXPLOIT_PATTERNS: List[str] = [
        r'\bdirtycow\b', r'\bgcc\b', r'\bg\+\+\b',
        r'\bexploit\b', r'\bshellcode\b',
        r'\bdos\b', r'\boverflow\b',
    ]

    def classify_command(self, command: str) -> Dict[str, Any]:
        """Classify a shell command.

        Args:
            command: The command string.

        Returns:
            Dict with attack_type, confidence, severity and reasoning.
        """
        cmd_lower = command.lower().strip()
        reasons: List[str] = []

        # Check each attack category in priority order
        mappings: List[Tuple[str, List[str], str, float, str]] = [
            ("credential_access", self._CRED_ACCESS_PATTERNS,
             "high", 0.9, "Credential access patterns detected."),
            ("privilege_escalation", self._PRIVESC_PATTERNS,
             "high", 0.85, "Privilege escalation commands detected."),
            ("persistence", self._PERSISTENCE_PATTERNS,
             "medium", 0.8, "Persistence mechanism commands detected."),
            ("command_and_control", self._C2_PATTERNS,
             "high", 0.9, "C2 channel setup patterns detected."),
            ("exploitation", self._EXPLOIT_PATTERNS,
             "critical", 0.85, "Exploitation commands detected."),
            ("defense_evasion", self._DEFENSE_EVASION_PATTERNS,
             "medium", 0.7, "Defense evasion patterns detected."),
            ("lateral_movement", self._LATERAL_PATTERNS,
             "high", 0.8, "Lateral movement commands detected."),
            ("data_exfiltration", self._EXFIL_PATTERNS,
             "high", 0.85, "Data exfiltration patterns detected."),
            ("reconnaissance", self._RECON_PATTERNS,
             "low", 0.8, "Reconnaissance commands detected."),
        ]

        for attack_type, patterns, severity, confidence, reason in mappings:
            for pattern in patterns:
                if re.search(pattern, cmd_lower):
                    reasons.append(reason)
                    return self._result(
                        attack_type, confidence, severity,
                        "; ".join(reasons),
                    )

        return self._result("unknown", 0.2, "low",
                            "Command does not match known attack patterns.")

    # ── HTTP classification ───────────────────────────────────────────

    def classify_http(self, method: str, path: str,
                      data: str = "") -> Dict[str, Any]:
        """Classify an HTTP request.

        Args:
            method: HTTP method.
            path: Request path.
            data: Request body.

        Returns:
            Dict with attack_type, confidence, severity and reasoning.
        """
        path_lower = path.lower()
        data_lower = data.lower()
        combined = f"{path_lower} {data_lower}"
        reasons: List[str] = []

        # SQL injection
        if re.search(r"(\bselect\b.*\bfrom\b|\bunion\b.*\bselect\b|"
                     r"\bdrop\b.*\btable\b|\binsert\b.*\binto\b|"
                     r"\bdelete\b.*\bfrom\b|' or |1=1|--\s)",
                     combined, re.IGNORECASE):
            reasons.append("SQL syntax detected in request.")
            return self._result("sql_injection", 0.9, "critical",
                                "; ".join(reasons))

        # XSS
        if re.search(r"(<script|onerror=|onload=|onmouseover=|"
                     r"javascript:|alert\s*\()",
                     combined, re.IGNORECASE):
            reasons.append("XSS payload patterns detected.")
            return self._result("xss", 0.85, "high",
                                "; ".join(reasons))

        # Path traversal
        if re.search(r"(\.\./|\.\.\\|%2e%2e/|%2e%2e\\)", path_lower) or \
           re.search(r"(\.\./|\.\.\\|%2e%2e/|%2e%2e\\)", data_lower):
            reasons.append("Path traversal sequence detected.")
            return self._result("path_traversal", 0.9, "high",
                                "; ".join(reasons))

        # Remote file inclusion
        if re.search(r"(include\s*=\s*(http|ftp)|require\s*=\s*http|"
                     r"file=\s*http)", data_lower):
            reasons.append("Remote file inclusion pattern detected.")
            return self._result("remote_file_inclusion", 0.8, "high",
                                "; ".join(reasons))

        # Command injection
        if re.search(r"(cmd=|exec=|system\(|passthru|shell_exec|"
                     r"`.*`|\$\(|;\s*(ls|id|whoami|cat)\b)",
                     combined, re.IGNORECASE):
            reasons.append("Command injection patterns detected.")
            return self._result("command_injection", 0.85, "critical",
                                "; ".join(reasons))

        # Directory enumeration
        if re.search(r"(/admin|/wp-admin|/login|/\.git|/\.env|"
                     r"/config|/backup|/phpmyadmin|/\.svn)",
                     path_lower):
            reasons.append("Sensitive path enumeration detected.")
            return self._result("directory_enumeration", 0.7, "medium",
                                "; ".join(reasons))

        # File upload attack
        if method.upper() == "POST" and \
           re.search(r"(\.php|\.asp|\.jsp|\.exe|\.sh|\.pl|\.py)\s*$",
                     path_lower):
            reasons.append("Executable file upload attempt.")
            return self._result("file_upload_attack", 0.75, "high",
                                "; ".join(reasons))

        # API abuse
        if method.upper() in ("PUT", "PATCH", "DELETE") or \
           re.search(r"/api/|/v1/|/v2/|/rest/|/graphql", path_lower):
            reasons.append("API manipulation or enumeration detected.")
            return self._result("api_abuse", 0.6, "medium",
                                "; ".join(reasons))

        return self._result("unknown", 0.15, "low",
                            "Request does not match known attack patterns.")

    # ── FTP classification ────────────────────────────────────────────

    def classify_ftp(self, command: str, args: str = "") -> Dict[str, Any]:
        """Classify an FTP command.

        Args:
            command: The FTP verb (USER, PASS, CWD, MKD, etc.).
            args: Arguments to the command.

        Returns:
            Dict with attack_type, confidence, severity and reasoning.
        """
        cmd = command.upper().strip()
        arg_lower = args.lower().strip()
        reasons: List[str] = []

        if cmd == "USER":
            if arg_lower in ("anonymous", "ftp", "admin", "root"):
                reasons.append(f"Suspicious FTP username '{args}'.")
                return self._result("default_credential", 0.8, "medium",
                                    "; ".join(reasons))
            return self._result("unknown", 0.1, "low",
                                "Standard FTP USER command.")

        if cmd == "PASS":
            if arg_lower in self._COMMON_BRUTE_PASSWORDS:
                reasons.append("Common password in FTP login.")
                return self._result("brute_force", 0.7, "medium",
                                    "; ".join(reasons))
            return self._result("unknown", 0.1, "low",
                                "Standard FTP PASS command.")

        if cmd in ("CWD", "CDUP"):
            if re.search(r'(\.\.|%2e%2e|etc|passwd|shadow)', arg_lower):
                reasons.append("Path traversal in FTP CWD.")
                return self._result("path_traversal", 0.85, "high",
                                    "; ".join(reasons))
            return self._result("directory_enumeration", 0.4, "low",
                                "FTP directory change.")

        if cmd in ("PORT", "EPRT", "PASV", "EPSV"):
            reasons.append("FTP data connection mode switch.")
            return self._result("lateral_movement", 0.3, "low",
                                "; ".join(reasons))

        if cmd in ("STOR", "STOU", "APPE"):
            if re.search(r'(\.exe|\.sh|\.bat|\.pl|\.php|\.jsp)', arg_lower):
                reasons.append("FTP upload of executable file.")
                return self._result("file_upload_attack", 0.75, "high",
                                    "; ".join(reasons))
            return self._result("file_upload_attack", 0.3, "low",
                                "FTP file upload.")

        if cmd in ("RETR", "SIZE", "MDTM"):
            reasons.append("FTP file download/inspection.")
            return self._result("data_exfiltration", 0.3, "low",
                                "; ".join(reasons))

        if cmd in ("MKD", "XMKD", "RMD", "XRMD", "DELE", "RNFR", "RNTO"):
            reasons.append("FTP file-system manipulation.")
            return self._result("defense_evasion", 0.4, "low",
                                "; ".join(reasons))

        return self._result("unknown", 0.1, "low",
                            f"FTP command {command} with no obvious malice.")

    # ── Helpers ───────────────────────────────────────────────────────

    def _result(self, attack_type: str, confidence: float,
                severity: str, reasoning: str) -> Dict[str, Any]:
        """Build a normalised classification result dict and update counts.

        Args:
            attack_type: The classification label.
            confidence: Confidence score 0.0-1.0.
            severity: Severity level string.
            reasoning: Human-readable explanation.

        Returns:
            Classified result dictionary.
        """
        key = attack_type if attack_type in self._classification_counts else "unknown"
        self._classification_counts[key] += 1
        return {
            "attack_type": attack_type,
            "confidence": round(confidence, 2),
            "severity": severity,
            "reasoning": reasoning,
        }

    def get_classification_summary(self) -> Dict[str, int]:
        """Return a count summary of every classification made so far.

        Returns:
            Dict mapping attack_type to total count.
        """
        return dict(self._classification_counts)

    def reset_counts(self) -> None:
        """Reset all internal classification counters to zero."""
        for key in self._classification_counts:
            self._classification_counts[key] = 0
        self._login_counts.clear()


# ──────────────────────────────────────────────────────────────────────
# 3. Threat Intelligence Scoring
# ──────────────────────────────────────────────────────────────────────

class ThreatScore:
    """Mutable container for a computed threat score."""

    __slots__ = (
        "overall_score", "severity", "factors",
        "recommendation", "confidence",
    )

    def __init__(
        self,
        overall_score: int = 0,
        severity: str = "info",
        factors: Optional[Dict[str, Any]] = None,
        recommendation: str = "ignore",
        confidence: float = 0.0,
    ) -> None:
        self.overall_score = overall_score
        self.severity = severity
        self.factors = factors or {}
        self.recommendation = recommendation
        self.confidence = confidence

    def to_dict(self) -> Dict[str, Any]:
        """Serialise to a plain dictionary."""
        return {
            "overall_score": self.overall_score,
            "severity": self.severity,
            "factors": self.factors,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
        }

    def __repr__(self) -> str:
        return (
            f"ThreatScore(overall={self.overall_score}, "
            f"severity='{self.severity}', rec='{self.recommendation}')"
        )


class ThreatIntelligence:
    """Compute threat intelligence scores for incoming attacks.

    Evaluates IP reputation, payload maliciousness, attack frequency,
    targeting specificity and MITRE technique severity to produce a
    composite 0-100 score and a concrete recommendation.
    """

    _KNOWN_MALICIOUS_IPS: Tuple[str, ...] = (
        "10.0.0.0", "10.0.0.1",
    )

    _SUSPICIOUS_ASN_KEYWORDS: Tuple[str, ...] = (
        "hosting", "vps", "vpn", "proxy", "tor", "datacenter",
        "colocation", "anonymous",
    )

    def score_attack(self, attack_data: dict) -> ThreatScore:
        """Score a full attack event and produce a ThreatScore.

        Expected keys in *attack_data*:
            src_ip, payload, session_id, service, path, technique_id

        Args:
            attack_data: Dictionary describing the attack.

        Returns:
            A ThreatScore instance.
        """
        src_ip = attack_data.get("src_ip", "0.0.0.0")
        payload = attack_data.get("payload", "")
        session_id = attack_data.get("session_id", "")
        service = attack_data.get("service", "")
        path = attack_data.get("path", "")
        technique_id = attack_data.get("technique_id", "")

        rep = self.evaluate_ip_reputation(src_ip)
        payload_score = self.evaluate_payload(payload)
        freq = self.evaluate_frequency(session_id)
        target_score = self._evaluate_targeting(service, path)
        tech_score = self._evaluate_technique(technique_id)

        factors: Dict[str, Any] = {
            "reputation_score": rep["score"],
            "reputation_detail": rep.get("detail", ""),
            "payload_malicious_score": payload_score,
            "frequency_score": freq,
            "targeting_score": target_score,
            "technique_score": tech_score,
            "ip_reputation_factors": rep.get("factors", []),
        }

        # Weighted composite (out of 100)
        overall = (
            rep["score"] * 0.25
            + payload_score * 0.25
            + freq * 0.15
            + target_score * 0.15
            + tech_score * 0.20
        )
        overall = max(0, min(100, round(overall)))

        severity = self._score_to_severity(overall)
        recommendation = self._score_to_recommendation(overall)
        confidence = round(min(1.0, (overall / 100.0) * 0.8 + 0.2), 2)

        return ThreatScore(
            overall_score=overall,
            severity=severity,
            factors=factors,
            recommendation=recommendation,
            confidence=confidence,
        )

    def evaluate_ip_reputation(self, ip_address: str) -> Dict[str, Any]:
        """Score an IP address based on reputation indicators.

        Args:
            ip_address: The source IP string.

        Returns:
            Dict with score (0-100), detail string, and factors list.
        """
        score = 10
        factors: List[str] = []

        # Private / local IPs are low risk
        if ip_address.startswith(("127.", "10.", "192.168.", "172.16.")):
            score = 5
            factors.append(f"private IP ({ip_address})")
            return {"score": score, "detail": "Private IP range", "factors": factors}

        # Hard-coded known-bad IPs
        if ip_address in self._KNOWN_MALICIOUS_IPS:
            score = 90
            factors.append(f"known malicious IP ({ip_address})")
            return {"score": score, "detail": "Known malicious IP", "factors": factors}

        # Check segments for suspicious patterns
        octets = ip_address.split(".")
        if len(octets) == 4:
            if octets[0] in ("1", "5", "13", "14", "23", "33", "34", "35",
                             "37", "38", "40", "41", "42", "43", "44", "45",
                             "46", "47", "48", "49", "50"):
                score += 5
                factors.append(f"external IP (first octet {octets[0]})")

        # Simulated GeoIP / ASN lookup based on octet patterns
        third_octet = int(octets[2]) if len(octets) >= 3 and octets[2].isdigit() else 0
        if third_octet > 200:
            score += 10
            factors.append("suspicious IP range (high host octet)")
        if len(octets) == 4 and octets[0].isdigit():
            first = int(octets[0])
            if first in (13, 23, 33, 34, 35, 37):
                score += 15
                factors.append("IP in known scanning-range block")

        score = min(100, score)
        return {
            "score": score,
            "detail": f"IP={ip_address} score={score}",
            "factors": factors,
        }

    def evaluate_payload(self, payload: str) -> int:
        """Score payload content for malicious indicators.

        Args:
            payload: Raw payload string.

        Returns:
            Score 0-100.
        """
        if not payload:
            return 0

        score = 0
        pl = payload.lower()

        indicators: List[Tuple[str, int]] = [
            (r"/etc/shadow", 30), (r"/etc/passwd", 20),
            (r"wget\s", 15), (r"curl\s", 15),
            (r"bash\s+-i", 25), (r"/dev/tcp/", 30),
            (r"chmod\s+777", 15), (r"sudo\s", 10),
            (r"base64", 10), (r"drop\s+table", 30),
            (r"union\s+select", 25), (r"' or ", 20),
            (r"<script>", 20), (r"onerror=", 20),
            (r"\.\./", 15), (r"cmd=", 15),
            (r"exec\(", 15), (r"system\(", 15),
            (r"python\s+-c", 15), (r"perl\s+-e", 15),
            (r"nc\s", 20), (r"ncat\s", 20),
            (r"powershell", 15), (r"Invoke-", 20),
            (r"mimikatz", 35), (r"pwdump", 30),
        ]

        for pattern, pts in indicators:
            if re.search(pattern, pl):
                score += pts

        return min(100, score)

    def evaluate_frequency(self, session_id: str) -> int:
        """Score based on event frequency for a given session.

        Currently returns a simulated value since real-time tracking
        requires external storage.  Override or extend for live use.

        Args:
            session_id: Unique session identifier.

        Returns:
            Score 0-100 (higher = more frequent / suspicious).
        """
        _ = session_id
        return 50

    def _evaluate_targeting(self, service: str, path: str) -> int:
        """Score how specifically targeted the service / path is.

        Args:
            service: Service name.
            path: Request path.

        Returns:
            Score 0-100.
        """
        score = 0
        svc = service.upper()
        p = path.lower()

        high_value = {"SSH": 20, "TELNET": 25, "HTTPS": 15, "MYSQL": 30}
        score += high_value.get(svc, 5)

        sensitive_paths = [
            "/admin", "/wp-admin", "/.env", "/.git/config", "/config",
            "/phpmyadmin", "/api/", "/backup", "/dump", "/db",
        ]
        for sp in sensitive_paths:
            if sp in p:
                score += 15
                break

        if any(ext in p for ext in (".sql", ".bak", ".old", ".swp", ".conf")):
            score += 10

        return min(100, score)

    def _evaluate_technique(self, technique_id: str) -> int:
        """Return a severity-based score for a MITRE technique ID.

        Args:
            technique_id: MITRE technique ID (e.g. 'T1190').

        Returns:
            Score 0-100.
        """
        severity_map: Dict[str, int] = {
            "low": 20, "medium": 50, "high": 75, "critical": 100,
        }
        mapper = MitreAttackMapper()
        technique = mapper.get_technique(technique_id)
        if technique:
            return severity_map.get(technique.get("severity", "low"), 20)
        return 20

    @staticmethod
    def _score_to_severity(score: int) -> str:
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 20:
            return "low"
        return "info"

    @staticmethod
    def _score_to_recommendation(score: int) -> str:
        if score >= 75:
            return "block"
        if score >= 50:
            return "investigate"
        if score >= 25:
            return "monitor"
        return "ignore"

    @staticmethod
    def calculate_priority(threat_score: ThreatScore) -> int:
        """Convert a ThreatScore into a priority level 1-5.

        Args:
            threat_score: A ThreatScore instance.

        Returns:
            Priority 1 (lowest) to 5 (highest).
        """
        s = threat_score.overall_score
        if s >= 80:
            return 5
        if s >= 60:
            return 4
        if s >= 40:
            return 3
        if s >= 20:
            return 2
        return 1

    @staticmethod
    def get_threat_level_color(score: int) -> str:
        """Return a hex colour string for a threat score.

        Green (safe) → yellow → orange → red (critical).

        Args:
            score: Threat score 0-100.

        Returns:
            Hex colour string e.g. '#ff0000'.
        """
        clamped = max(0, min(100, score))
        if clamped < 25:
            return "#00cc00"  # green
        if clamped < 50:
            return "#cccc00"  # yellow
        if clamped < 75:
            return "#ff8800"  # orange
        return "#ff0000"      # red


# ──────────────────────────────────────────────────────────────────────
# 4. Behavioral Fingerprinting
# ──────────────────────────────────────────────────────────────────────

class BehavioralFingerprinter:
    """Analyse session event sequences to build behavioural fingerprints.

    Fingerprints capture command patterns, timing characteristics,
    error rates, tool usage and an automation score to distinguish
    human attackers from automated bots.
    """

    _TOOL_SIGNATURES: Dict[str, Tuple[str, ...]] = {
        "nmap": ("nmap", "zenmap"),
        "sqlmap": ("sqlmap",),
        "hydra": ("hydra",),
        "medusa": ("medusa",),
        "masscan": ("masscan",),
        "metasploit": ("msfconsole", "msfvenom", "exploit"),
        "nikto": ("nikto",),
        "gobuster": ("gobuster", "dirbuster"),
        "wpscan": ("wpscan",),
        "aircrack": ("aircrack", "airodump", "aireplay"),
        "burp": ("burp", "intruder"),
        "nc": ("nc", "ncat", "netcat"),
        "curl": ("curl",),
        "wget": ("wget",),
        "python": ("python", "python3"),
        "perl": ("perl",),
        "socat": ("socat",),
    }

    def __init__(self) -> None:
        self._typing_speed_log: Dict[str, List[float]] = {}

    def analyze_session(self, session_id: str,
                        events: List[dict]) -> Dict[str, Any]:
        """Produce a behavioural fingerprint from a list of session events.

        Each event dict should contain at least:
            - ``command`` (str): the command issued
            - ``timestamp`` (str, ISO format): when it occurred
            - ``success`` (bool, optional): whether the command succeeded

        Args:
            session_id: Unique session identifier.
            events: Ordered list of event dictionaries.

        Returns:
            Fingerprint dictionary with behavioural characteristics.
        """
        if not events:
            return self._empty_fingerprint(session_id)

        commands = [e.get("command", "") for e in events]
        timestamps = self._parse_timestamps(events)
        successes = [e.get("success", True) for e in events]

        cmd_sequence = self._classify_command_sequence(commands)
        avg_len = self._avg_command_length(commands)
        typing_speeds = self._compute_typing_speeds(commands, timestamps)
        speed_avg = sum(typing_speeds) / len(typing_speeds) if typing_speeds else 0.0
        speed_var = (
            sum((s - speed_avg) ** 2 for s in typing_speeds) / len(typing_speeds)
            if typing_speeds else 0.0
        )
        time_of_day = self._classify_time_of_day(timestamps)
        duration = self._session_duration(timestamps)
        distinct_commands = list(dict.fromkeys(c.lower().split()[0] for c in commands if c.strip()))
        error_rate = successes.count(False) / len(successes) if successes else 0.0
        mistakes = self._detect_mistakes(commands)
        tools = self._detect_tools(commands)
        automation_score = self._compute_automation_score(
            typing_speeds, error_rate, time_of_day, duration,
        )
        skill = self._classify_skill(commands, automation_score, avg_len)

        fingerprint = {
            "session_id": session_id,
            "command_sequence_pattern": [c for c in cmd_sequence if c],
            "avg_command_length": round(avg_len, 2),
            "typing_speed_avg": round(speed_avg, 2),
            "typing_speed_variance": round(speed_var, 2),
            "session_time_of_day": time_of_day,
            "session_duration": round(duration, 2),
            "commands_used": distinct_commands,
            "error_rate": round(error_rate, 3),
            "common_mistakes": mistakes[:5],
            "tools_used": tools,
            "automation_score": round(automation_score, 2),
            "skill_level": skill,
            "fingerprint_id": "",
        }
        fingerprint["fingerprint_id"] = self.get_fingerprint_hash(fingerprint)
        return fingerprint

    def _empty_fingerprint(self, session_id: str) -> Dict[str, Any]:
        fp = {
            "session_id": session_id,
            "command_sequence_pattern": [],
            "avg_command_length": 0.0,
            "typing_speed_avg": 0.0,
            "typing_speed_variance": 0.0,
            "session_time_of_day": "unknown",
            "session_duration": 0.0,
            "commands_used": [],
            "error_rate": 0.0,
            "common_mistakes": [],
            "tools_used": [],
            "automation_score": 0.0,
            "skill_level": "unknown",
            "fingerprint_id": "",
        }
        fp["fingerprint_id"] = self.get_fingerprint_hash(fp)
        return fp

    @staticmethod
    def _parse_timestamps(events: List[dict]) -> List[datetime]:
        parsed: List[datetime] = []
        for e in events:
            ts = e.get("timestamp", "")
            if ts:
                try:
                    parsed.append(datetime.fromisoformat(ts))
                except (ValueError, TypeError):
                    parsed.append(datetime.now(timezone.utc))
            else:
                parsed.append(datetime.now(timezone.utc))
        return parsed

    @staticmethod
    def _classify_command_sequence(commands: List[str]) -> List[str]:
        seq: List[str] = []
        for cmd in commands:
            c = cmd.strip().lower()
            if not c:
                seq.append("empty")
            elif re.search(r'(ls|dir|ll|echo)', c):
                seq.append("inspect")
            elif re.search(r'(cd|pwd)', c):
                seq.append("navigate")
            elif re.search(r'(cat|more|less|head|tail|strings)', c):
                seq.append("read")
            elif re.search(r'(wget|curl|nc|fetch|scp)', c):
                seq.append("download")
            elif re.search(r'(sudo|su|chmod|chown|passwd)', c):
                seq.append("elevate")
            elif re.search(r'(rm|shred|kill|pkill)', c):
                seq.append("remove")
            elif re.search(r'(ps|top|htop|netstat|ss|ip)', c):
                seq.append("inspect")
            elif re.search(r'(id|whoami|uname|hostname)', c):
                seq.append("enumerate")
            elif re.search(r'(python|perl|bash|sh|powershell)', c):
                seq.append("script")
            elif re.search(r'(tar|gzip|zip|gpg)', c):
                seq.append("package")
            elif re.search(r'(useradd|adduser|usermod|crontab)', c):
                seq.append("configure")
            elif re.search(r'(ssh|telnet|rlogin|socat)', c):
                seq.append("network")
            else:
                seq.append("other")
        return seq

    @staticmethod
    def _avg_command_length(commands: List[str]) -> float:
        if not commands:
            return 0.0
        return sum(len(c) for c in commands) / len(commands)

    @staticmethod
    def _compute_typing_speeds(
        commands: List[str], timestamps: List[datetime],
    ) -> List[float]:
        speeds: List[float] = []
        for i in range(1, min(len(commands), len(timestamps))):
            delta = (timestamps[i] - timestamps[i - 1]).total_seconds()
            cmd_len = len(commands[i])
            if delta > 0 and cmd_len > 0:
                speed = cmd_len / delta
                speeds.append(speed)
            elif delta > 0:
                speeds.append(0.0)
        return speeds

    @staticmethod
    def _classify_time_of_day(timestamps: List[datetime]) -> str:
        if not timestamps:
            return "unknown"
        hour = timestamps[0].hour
        if 0 <= hour < 6:
            return "night"
        if 6 <= hour < 12:
            return "morning"
        if 12 <= hour < 18:
            return "afternoon"
        return "evening"

    @staticmethod
    def _session_duration(timestamps: List[datetime]) -> float:
        if len(timestamps) < 2:
            return 0.0
        return (timestamps[-1] - timestamps[0]).total_seconds()

    @staticmethod
    def _detect_mistakes(commands: List[str]) -> List[str]:
        mistakes: List[str] = []
        common_typos = {
            "sl": "ls", "c": "cd", "pws": "pws", "pwd": "pwd",
            "cst": "cat", "mroe": "more", "gred": "grep",
            "sdo": "sudo", "socat": "socat", "nmap": "nmap",
        }
        for cmd in commands:
            parts = cmd.strip().lower().split()
            if not parts:
                continue
            base = parts[0]
            if base in common_typos:
                mistakes.append(f"typo: '{base}' may be '{common_typos[base]}'")
            # Command not found simulation
            if base.startswith("./") and len(base) < 5:
                mistakes.append(f"wrong paths: './{base[2:]}' may not exist")
        return mistakes

    def _detect_tools(self, commands: List[str]) -> List[str]:
        found: List[str] = []
        for tool, sigs in self._TOOL_SIGNATURES.items():
            for cmd in commands:
                c = cmd.strip().lower()
                if any(sig in c for sig in sigs):
                    found.append(tool)
                    break
        return found

    @staticmethod
    def _compute_automation_score(
        typing_speeds: List[float],
        error_rate: float,
        time_of_day: str,
        duration: float,
    ) -> float:
        score = 0.0
        if not typing_speeds:
            score += 0.3
        else:
            avg_speed = sum(typing_speeds) / len(typing_speeds)
            # Very fast uniform typing suggests automation
            if avg_speed > 15 and max(typing_speeds) - min(typing_speeds) < 5:
                score += 0.4
            elif avg_speed > 10:
                score += 0.2

        # Low error rate + very fast is suspicious
        if error_rate < 0.1 and (not typing_speeds or sum(typing_speeds) / len(typing_speeds) > 8):
            score += 0.2

        # Overnight sessions are more likely automated
        if time_of_day == "night":
            score += 0.15

        # Very short sessions with many commands
        if duration < 30 and len(typing_speeds) > 5:
            score += 0.15

        return min(1.0, score + 0.1)

    @staticmethod
    def _classify_skill(commands: List[str], automation_score: float,
                        avg_length: float) -> str:
        if automation_score > 0.7:
            return "expert"

        soph_count = 0
        soph_cues = (
            r'python', r'socat', r'ncat', r'mknod',
            r'ld_preload', r'ptrace', r'reverse',
            r'port.*forward', r'tunnel', r'proxy',
        )
        for cmd in commands:
            c = cmd.lower()
            for cue in soph_cues:
                if re.search(cue, c):
                    soph_count += 1
                    break

        if soph_count >= 3:
            return "expert"
        if soph_count >= 1:
            return "advanced"
        if avg_length > 40:
            return "intermediate"
        return "novice"

    @staticmethod
    def compare_fingerprints(fp1: Dict[str, Any],
                             fp2: Dict[str, Any]) -> float:
        """Compute a similarity score between two fingerprints.

        Args:
            fp1: First fingerprint dict.
            fp2: Second fingerprint dict.

        Returns:
            Similarity score 0.0 (completely different) to 1.0 (identical).
        """
        score = 0.0
        fields = 0

        # Command type sequence similarity (Dice coefficient)
        seq1 = set(fp1.get("command_sequence_pattern", []))
        seq2 = set(fp2.get("command_sequence_pattern", []))
        if seq1 and seq2:
            intersection = len(seq1 & seq2)
            score += 2 * intersection / (len(seq1) + len(seq2))
        elif not seq1 and not seq2:
            score += 1.0
        fields += 1

        # Tools overlap
        tools1 = set(fp1.get("tools_used", []))
        tools2 = set(fp2.get("tools_used", []))
        if tools1 or tools2:
            inter = len(tools1 & tools2)
            union = len(tools1 | tools2)
            score += inter / union if union else 1.0
        else:
            score += 1.0
        fields += 1

        # Commands overlap
        cmds1 = set(fp1.get("commands_used", []))
        cmds2 = set(fp2.get("commands_used", []))
        if cmds1 or cmds2:
            inter = len(cmds1 & cmds2)
            union = len(cmds1 | cmds2)
            score += inter / union if union else 1.0
        else:
            score += 1.0
        fields += 1

        # Numeric similarity
        for key in ("avg_command_length", "typing_speed_avg", "automation_score"):
            a = fp1.get(key, 0)
            b = fp2.get(key, 0)
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                diff = abs(a - b)
                sim = max(0.0, 1.0 - diff / max(max(abs(a), abs(b)), 1))
                score += sim
                fields += 1

        # Skill level
        if fp1.get("skill_level") == fp2.get("skill_level"):
            score += 1.0
        fields += 1

        return round(score / max(fields, 1), 4)

    @staticmethod
    def get_fingerprint_hash(fingerprint: Dict[str, Any]) -> str:
        """Produce a consistent hex hash from the fingerprint's salient fields.

        Args:
            fingerprint: A behavioural fingerprint dict.

        Returns:
            SHA-256 hex digest string (first 16 chars).
        """
        canonical = {
            "pattern": fingerprint.get("command_sequence_pattern"),
            "tools": sorted(fingerprint.get("tools_used", [])),
            "commands": sorted(fingerprint.get("commands_used", [])),
            "speed_avg": fingerprint.get("typing_speed_avg"),
            "automation": fingerprint.get("automation_score"),
            "skill": fingerprint.get("skill_level"),
            "time_of_day": fingerprint.get("session_time_of_day"),
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ──────────────────────────────────────────────────────────────────────
# 5. Campaign Correlation
# ──────────────────────────────────────────────────────────────────────

class CampaignCorrelator:
    """Group related attacks into campaigns based on shared characteristics.

    Supports correlation by source IP, MITRE technique, timing windows,
    and targeted services.  Tracks active campaigns internally.
    """

    _KNOWN_GROUPS: Dict[Tuple[str, ...], str] = {
        ("T1110", "T1078", "T1059"): "APT-C-36",
        ("T1190", "T1059", "T1505"): "APT29",
        ("T1133", "T1059", "T1021"): "PERSISTENT_SCOUT",
        ("T1110", "T1078"): "PASSWORD_SPRAY_BOT",
        ("T1190", "T1509"): "EXPLOIT_KIT_GENERIC",
    }

    def __init__(self) -> None:
        self._campaigns: Dict[str, Dict[str, Any]] = {}
        self._attack_counter: int = 0

    def analyze_attacks(self, attacks: List[dict]) -> List[Dict[str, Any]]:
        """Run all correlation engines over the provided attack list.

        Each attack dict should minimally contain:
            - ``id`` (str): unique attack identifier
            - ``src_ip`` (str)
            - ``service`` (str)
            - ``technique_id`` (str, optional)
            - ``timestamp`` (str, ISO format)

        Args:
            attacks: List of attack event dictionaries.

        Returns:
            A list of campaign dictionaries.
        """
        self._attack_counter += len(attacks)
        by_ip = self.correlate_by_ip(attacks)
        by_tech = self.correlate_by_technique(attacks)
        by_time = self.correlate_by_timing(attacks, window_minutes=30)
        by_target = self.correlate_by_target(attacks)

        campaigns: List[Dict[str, Any]] = []
        campaign_id = 0

        # Merge correlations into campaigns
        merged = self._merge_correlations(by_ip, by_tech, by_time, by_target)
        for group in merged:
            campaign_id += 1
            cid = f"CAMPAIGN-{campaign_id:04d}"
            src_ips = self._unique_field(group.get("attacks", []), "src_ip")
            tech_ids = self._unique_field(group.get("attacks", []),
                                          "technique_id")
            services = self._unique_field(group.get("attacks", []), "service")
            timestamps = sorted(
                a.get("timestamp", "") for a in group.get("attacks", [])
                if a.get("timestamp")
            )

            campaign: Dict[str, Any] = {
                "campaign_id": cid,
                "attack_ids": [a.get("id", "") for a in group.get("attacks", [])],
                "common_src_ips": src_ips,
                "techniques_used": tech_ids,
                "targeted_services": services,
                "time_span": {
                    "start": timestamps[0] if timestamps else "",
                    "end": timestamps[-1] if timestamps else "",
                },
                "intensity": self._calculate_intensity(group.get("attacks", [])),
                "attribution": self._attribution(tech_ids, services),
                "signature": self._campaign_signature(tech_ids, services),
                "indicators": self._extract_indicators(group.get("attacks", [])),
            }
            self._campaigns[cid] = campaign
            campaigns.append(campaign)

        return campaigns

    def correlate_by_ip(self, attacks: List[dict]) -> Dict[str, List[dict]]:
        """Group attacks by source IP address.

        Args:
            attacks: List of attack event dicts.

        Returns:
            Dict mapping IP -> list of attacks.
        """
        groups: Dict[str, List[dict]] = {}
        for a in attacks:
            ip = a.get("src_ip", "unknown")
            groups.setdefault(ip, []).append(a)
        return groups

    def correlate_by_technique(self, attacks: List[dict]) -> Dict[str, List[dict]]:
        """Group attacks by MITRE technique ID.

        Args:
            attacks: List of attack event dicts.

        Returns:
            Dict mapping technique_id -> list of attacks.
        """
        groups: Dict[str, List[dict]] = {}
        for a in attacks:
            tid = a.get("technique_id", "unknown")
            groups.setdefault(tid, []).append(a)
        return groups

    def correlate_by_timing(self, attacks: List[dict],
                            window_minutes: int = 30) -> Dict[str, List[dict]]:
        """Group attacks into time-based windows.

        Args:
            attacks: List of attack event dicts.
            window_minutes: Size of the correlation window in minutes.

        Returns:
            Dict mapping window key -> list of attacks.
        """
        if not attacks:
            return {}

        parsed: List[Tuple[int, dict]] = []
        for a in attacks:
            ts = a.get("timestamp", "")
            try:
                dt = datetime.fromisoformat(ts)
                parsed.append((int(dt.timestamp() // (window_minutes * 60)), a))
            except (ValueError, TypeError):
                parsed.append((0, a))

        groups: Dict[str, List[dict]] = {}
        for bucket, attack in parsed:
            key = f"time_window_{bucket}"
            groups.setdefault(key, []).append(attack)
        return groups

    def correlate_by_target(self, attacks: List[dict]) -> Dict[str, List[dict]]:
        """Group attacks by targeted service.

        Args:
            attacks: List of attack event dicts.

        Returns:
            Dict mapping service -> list of attacks.
        """
        groups: Dict[str, List[dict]] = {}
        for a in attacks:
            svc = a.get("service", "unknown")
            groups.setdefault(svc, []).append(a)
        return groups

    def get_active_campaigns(self) -> List[Dict[str, Any]]:
        """Return all currently tracked campaigns.

        Returns:
            List of campaign dictionaries.
        """
        return list(self._campaigns.values())

    def get_campaign_summary(self, campaign_id: str) -> str:
        """Produce a human-readable summary of a campaign.

        Args:
            campaign_id: The campaign identifier.

        Returns:
            A multiline human-readable summary string, or
            'Campaign not found.' if unknown.
        """
        camp = self._campaigns.get(campaign_id)
        if not camp:
            return "Campaign not found."

        lines = [
            f"Campaign: {campaign_id}",
            f"Attacks: {len(camp['attack_ids'])}",
            f"Source IPs: {', '.join(camp['common_src_ips'][:5])}",
            f"Techniques: {', '.join(camp['techniques_used'][:10])}",
            f"Targets: {', '.join(camp['targeted_services'][:5])}",
            f"Period: {camp['time_span']['start']} -> {camp['time_span']['end']}",
            f"Intensity: {camp['intensity']}",
            f"Attribution: {camp['attribution'] or 'Unattributed'}",
            f"Signature: {camp['signature']}",
            f"Indicators: {', '.join(camp['indicators'][:8])}",
        ]
        return "\n".join(lines)

    # ── Internal helpers ──────────────────────────────────────────────

    @staticmethod
    def _merge_correlations(
        *groups: Dict[str, List[dict]],
    ) -> List[Dict[str, Any]]:
        """Merge multiple grouping dicts into a deduplicated campaign list.

        Args:
            *groups: Variable number of ``{key: [attacks]}`` dicts.

        Returns:
            List of merged group dicts with ``key`` and ``attacks`` fields.
        """
        seen_ids: set = set()
        merged: List[Dict[str, Any]] = []

        for group in groups:
            for key, attacks in group.items():
                ids = frozenset(a.get("id", "") for a in attacks if a.get("id"))
                if ids and ids not in seen_ids:
                    seen_ids.add(ids)
                    merged.append({"key": key, "attacks": attacks})
        return merged

    @staticmethod
    def _unique_field(attacks: List[dict], field: str) -> List[str]:
        vals: List[str] = []
        seen: set = set()
        for a in attacks:
            v = a.get(field, "")
            if v and v not in seen:
                seen.add(v)
                vals.append(v)
        return vals

    @staticmethod
    def _calculate_intensity(attacks: List[dict]) -> str:
        count = len(attacks)
        if count >= 20:
            return "high"
        if count >= 10:
            return "medium"
        return "low"

    def _attribution(self, techniques: List[str],
                     services: List[str]) -> Optional[str]:
        key = tuple(sorted(techniques))
        if key in self._KNOWN_GROUPS:
            return self._KNOWN_GROUPS[key]

        for known_key, name in self._KNOWN_GROUPS.items():
            if key[:len(known_key)] == known_key:
                return name
        return None

    @staticmethod
    def _campaign_signature(techniques: List[str],
                            services: List[str]) -> str:
        raw = json.dumps(
            {"tech": sorted(techniques), "svc": sorted(services)},
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.md5(raw.encode()).hexdigest()[:12]

    @staticmethod
    def _extract_indicators(attacks: List[dict]) -> List[str]:
        indicators: List[str] = []
        seen: set = set()
        for a in attacks:
            for key in ("src_ip", "username", "payload"):
                val = a.get(key, "")
                if val and val not in seen and len(val) > 2:
                    prefix = key[0].upper()
                    indicator = f"{prefix}:{val}"
                    seen.add(val)
                    indicators.append(indicator)
        return indicators[:20]
