"""
Fake content generation, canary tokens, download management,
and malware upload analysis for the Honeypot.

Provides realistic decoy artefacts to lure and detect attackers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import random
import re
import string
import struct
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

FAKE_CREDENTIALS: list[dict[str, str]] = [
    {"username": "administrator", "password": "P@ssw0rd2024!", "role": "Domain Admin", "department": "IT"},
    {"username": "j.smith", "password": "Summer2024!", "role": "Network Engineer", "department": "IT"},
    {"username": "m.johnson", "password": "Welcome1#2024", "role": "DB Admin", "department": "IT"},
    {"username": "a.williams", "password": "Qwerty12345!", "role": "Developer", "department": "Engineering"},
    {"username": "l.brown", "password": "Oct0ber2024!", "role": "Manager", "department": "Operations"},
    {"username": "k.davis", "password": "P@$$w0rd!23", "role": "Security Analyst", "department": "Security"},
    {"username": "r.miller", "password": "Spring2024!", "role": "DevOps", "department": "Engineering"},
    {"username": "s.wilson", "password": "F@ll2024Pass", "role": "IT Support", "department": "IT"},
    {"username": "t.moore", "password": "Admin!2345", "role": "System Admin", "department": "IT"},
    {"username": "j.taylor", "password": "ChangeMe2024!", "role": "Developer", "department": "Engineering"},
    {"username": "backup_admin", "password": "Bkp@dmin2024", "role": "Backup Operator", "department": "IT"},
    {"username": "svc_monitor", "password": "M0nitor!ng24", "role": "Service Account", "department": "IT"},
    {"username": "deploy_user", "password": "D3pl0y@2024", "role": "Deployment", "department": "Engineering"},
    {"username": "audit_account", "password": "Audit!2024#", "role": "Auditor", "department": "Security"},
    {"username": "root", "password": "T0p$ecret2024", "role": "root", "department": "IT"},
]


class FakeFileGenerator:
    """Generates realistic-looking fake sensitive file content.

    All methods return string content only — nothing is written to disk.
    Every generated value is explicitly marked as fake and harmless.
    """

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = random.Random(seed)

    # ------------------------------------------------------------------
    # Utility helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    def _pick(self, items: list[str]) -> str:
        return self._rng.choice(items)

    def _hex(self, length: int) -> str:
        return "".join(self._rng.choices("0123456789abcdef", k=length))

    def _alnum(self, length: int) -> str:
        return "".join(self._rng.choices(string.ascii_letters + string.digits, k=length))

    def _base64(self, length: int) -> str:
        raw = os.urandom(length)
        return base64.b64encode(raw).decode()

    # ------------------------------------------------------------------
    # Fake file generators
    # ------------------------------------------------------------------

    def generate_credentials(self, domain: str = "corp.local") -> dict[str, str]:
        """Return a dict with a fake credentials CSV file.

        Args:
            domain: Domain name used for email addresses.

        Returns:
            ``{"credentials.csv": <CSV string>}``
        """
        header = "username,password,role,department,email,last_password_change,account_status"
        rows: list[str] = [header]
        for cred in FAKE_CREDENTIALS:
            email = f"{cred['username']}@{domain}"
            changed = f"2024-{self._rng.randint(1,12):02d}-{self._rng.randint(1,28):02d}"
            status = self._rng.choice(["active", "active", "active", "locked"])
            rows.append(f"{cred['username']},{cred['password']},{cred['role']},{cred['department']},{email},{changed},{status}")
        return {"credentials.csv": "\n".join(rows)}

    def generate_database_dump(self, db_name: str = "customers") -> dict[str, str]:
        """Return a dict with a fake SQL dump file.

        Args:
            db_name: Name of the dumped database.

        Returns:
            ``{f"{db_name}.sql": <SQL string>}``
        """
        lines: list[str] = [
            f"-- Honeypot SQL Dump — {db_name}",
            f"-- Generated: {self._timestamp()}",
            f"-- WARNING: This is a decoy file. All data is synthetic.",
            "",
            f"CREATE DATABASE IF NOT EXISTS `{db_name}`;",
            f"USE `{db_name}`;",
            "",
            "DROP TABLE IF EXISTS `users`;",
            "CREATE TABLE `users` (",
            "  `id` int(11) NOT NULL AUTO_INCREMENT,",
            "  `name` varchar(255) NOT NULL,",
            "  `email` varchar(255) NOT NULL,",
            "  `phone` varchar(20) DEFAULT NULL,",
            "  `address` text DEFAULT NULL,",
            "  `credit_card_last4` char(4) DEFAULT NULL,",
            "  `password_hash` varchar(255) NOT NULL,",
            "  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,",
            "  PRIMARY KEY (`id`)",
            ") ENGINE=InnoDB AUTO_INCREMENT=1001 DEFAULT CHARSET=utf8mb4;",
            "",
            "LOCK TABLES `users` WRITE;",
        ]

        first_names = ["Alice", "Bob", "Charlie", "Diana", "Edward", "Fiona", "George", "Hannah",
                        "Ivan", "Julia", "Kevin", "Laura", "Michael", "Nancy", "Oscar", "Patricia",
                        "Quinn", "Rachel", "Samuel", "Tina", "Uma", "Victor", "Wendy", "Xavier",
                        "Yvonne", "Zachary"]
        last_names = ["Anderson", "Baker", "Clark", "Davis", "Evans", "Foster", "Garcia", "Harris",
                       "Irwin", "Jackson", "Khan", "Lee", "Martinez", "Nguyen", "Owens", "Patel",
                       "Quinn", "Reed", "Smith", "Taylor", "Underwood", "Vasquez", "Williams", "Xu",
                       "Young", "Zhang"]

        for i in range(1, 101):
            first = self._pick(first_names)
            last = self._pick(last_names)
            name = f"{first} {last}"
            email = f"{first.lower()}.{last.lower()}{self._rng.randint(1, 99)}@example.com"
            phone = f"+1-555-{self._rng.randint(100, 999):03d}-{self._rng.randint(1000, 9999):04d}"
            street = f"{self._rng.randint(100, 9999)} {self._pick(['Oak', 'Elm', 'Maple', 'Pine', 'Cedar', 'Birch', 'Walnut', 'Cherry'])} {self._pick(['St', 'Ave', 'Blvd', 'Dr', 'Ln', 'Ct'])}"
            city = self._pick(["Springfield", "Riverside", "Fairview", "Madison", "Georgetown", "Burlington", "Franklin", "Bristol"])
            address = f"{street}, {city}, {self._pick(['CA', 'NY', 'TX', 'FL', 'IL', 'WA', 'CO', 'MA'])} {self._rng.randint(10000, 99999)}"
            last4 = f"{self._rng.randint(1000, 9999):04d}"
            pwhash = hashlib.sha256(f"fake_password_{i}_{self._rng.random()}".encode()).hexdigest()
            created = f"2024-{self._rng.randint(1,12):02d}-{self._rng.randint(1,28):02d} {self._rng.randint(0,23):02d}:{self._rng.randint(0,59):02d}:{self._rng.randint(0,59):02d}"
            lines.append(
                f"INSERT INTO `users` VALUES "
                f"({i}, '{name}', '{email}', '{phone}', '{address}', '{last4}', '{pwhash}', '{created}');"
            )

        lines.append("UNLOCK TABLES;")
        return {f"{db_name}.sql": "\n".join(lines)}

    def generate_config_file(self, app_name: str = "webapp") -> dict[str, str]:
        """Return a dict with a fake JSON/YAML config file.

        Args:
            app_name: Application name.

        Returns:
            ``{f"{app_name}_config.json": <JSON string>}``
        """
        config: dict[str, Any] = {
            "app_name": app_name,
            "version": f"{self._rng.randint(1, 5)}.{self._rng.randint(0, 9)}.{self._rng.randint(0, 99)}",
            "environment": self._pick(["production", "staging", "development"]),
            "server": {
                "host": "0.0.0.0",
                "port": self._rng.choice([3000, 443, 8080, 8443]),
                "ssl_enabled": True,
                "ssl_cert_path": "/etc/ssl/certs/server.crt",
                "ssl_key_path": "/etc/ssl/private/server.key",
            },
            "database": {
                "host": "db.internal.corp.local",
                "port": 5432,
                "name": f"{app_name}_prod",
                "user": "app_user",
                "password": f"db_{self._hex(16)}",
                "pool_size": self._rng.choice([5, 10, 20]),
                "ssl_mode": "require",
            },
            "redis": {
                "host": "redis.internal.corp.local",
                "port": 6379,
                "password": f"r3d1s_{self._hex(12)}",
                "db": 0,
            },
            "api_keys": {
                "stripe": f"DECOY_s_{self._hex(24)}",
                "sendgrid": f"SG.{self._base64(16)}.{self._base64(16)}",
                "aws_access_key": f"DECOY_A_{self._alnum(16)}",
                "aws_secret_key": self._base64(20),
                "recaptcha_site_key": f"{self._hex(32)}",
                "recaptcha_secret_key": f"{self._hex(40)}",
            },
            "jwt": {
                "secret": self._hex(64),
                "algorithm": "HS256",
                "expiry_hours": 24,
            },
            "encryption": {
                "key": self._hex(32),
                "iv": self._hex(16),
            },
            "logging": {
                "level": self._pick(["INFO", "DEBUG", "WARN"]),
                "endpoint": "https://logs.corp.local:5044",
                "token": f"log_{self._hex(24)}",
            },
            "admin": {
                "username": "admin",
                "password_hash": hashlib.sha256(f"fake_admin_{self._rng.random()}".encode()).hexdigest(),
                "totp_secret": self._base64(10),
            },
            "_notice": "HONEYPOT DECOY — All credentials in this file are synthetic and monitored.",
        }
        return {f"{app_name}_config.json": json.dumps(config, indent=2)}

    def generate_private_key(self, key_type: str = "RSA") -> dict[str, str]:
        """Return a dict with a fake PEM-formatted private key.

        Args:
            key_type: ``"RSA"`` or ``"ECDSA"``.

        Returns:
            ``{"id_rsa": <PEM string>}``
        """
        pem_parts: list[str] = [
            f"-----BEGIN {key_type} PRIVATE KEY-----",
            "HONEYPOT DECOY KEY — NOT A REAL PRIVATE KEY",
            "This key is synthetic and generated for decoy purposes.",
            "Any use of this key will be logged and alerted upon.",
            "",
        ]
        for _ in range(self._rng.randint(8, 16)):
            pem_parts.append(self._base64(48))
        pem_parts.append(f"-----END {key_type} PRIVATE KEY-----")
        filename = "id_rsa" if key_type.upper() == "RSA" else "id_ecdsa"
        return {filename: "\n".join(pem_parts)}

    def generate_krb5_keytab(self) -> dict[str, str]:
        """Return a dict with a fake Kerberos keytab (base64-encoded).

        Returns:
            ``{"krb5.keytab": <base64 string>}``
        """
        principal = f"HTTP/server.corp.local@{self._pick(['CORP.LOCAL', 'AD.CORP.LOCAL'])}"
        kvno = self._rng.randint(1, 10)
        key_bytes = os.urandom(32)
        key_base64 = base64.b64encode(key_bytes).decode()
        content = (
            f"# HONEYPOT DECOY KEYTAB\n"
            f"# Generated: {self._timestamp()}\n"
            f"principal: {principal}\n"
            f"kvno: {kvno}\n"
            f"key (base64): {key_base64}\n"
            f"enctype: {self._pick(['aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96', 'arcfour-hmac'])}\n"
        )
        return {"krb5.keytab": base64.b64encode(content.encode()).decode()}

    def generate_cloud_credentials(self, provider: str = "aws") -> dict[str, str]:
        """Return a dict with fake cloud provider credentials.

        Args:
            provider: ``"aws"``, ``"azure"``, or ``"gcp"``.

        Returns:
            ``{"credentials": <credential string>}``
        """
        if provider.lower() == "aws":
            creds = (
                "[default]\n"
                f"aws_access_key_id = DECOY_A_{self._alnum(16)}\n"
                f"aws_secret_access_key = {self._alnum(20)}+{self._alnum(16)}\n"
                f"aws_session_token = {self._base64(40)}\n"
                f"region = {self._pick(['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'])}\n"
                f"output = json\n"
            )
            return {"aws_credentials.ini": creds}
        elif provider.lower() == "azure":
            creds = (
                "{\n"
                f'  "appId": "{uuid.uuid4()}",\n'
                f'  "displayName": "honeypot-decoy-{self._rng.randint(1000, 9999)}",\n'
                f'  "password": "{self._hex(32)}",\n'
                f'  "tenant": "{uuid.uuid4()}",\n'
                f'  "subscriptionId": "{uuid.uuid4()}"\n'
                "}\n"
            )
            return {"azure_sp_credentials.json": creds}
        else:
            creds = (
                "{\n"
                f'  "type": "service_account",\n'
                f'  "project_id": "honeypot-decoy-{self._rng.randint(10000, 99999)}",\n'
                f'  "private_key_id": "{self._hex(40)}",\n'
                f'  "private_key": "-----BEGIN PRIVATE KEY-----\\nHONEYPOT DECOY\\n{self._base64(96)}\\n-----END PRIVATE KEY-----",\n'
                f'  "client_email": "decoy-{self._rng.randint(1000, 9999)}@honeypot-decoy.iam.gserviceaccount.com",\n'
                f'  "client_id": "{self._rng.randint(1_000_000_000_000_000_000, 9_999_999_999_999_999_999)}",\n'
                f'  "auth_uri": "https://accounts.google.com/o/oauth2/auth",\n'
                f'  "token_uri": "https://oauth2.googleapis.com/token"\n'
                "}\n"
            )
            return {"gcp_service_account.json": creds}

    def generate_vpn_config(self) -> dict[str, str]:
        """Return a dict with a fake OpenVPN configuration.

        Returns:
            ``{"vpn.ovpn": <OpenVPN config string>}``
        """
        config = (
            "# HONEYPOT DECOY — OpenVPN Configuration\n"
            "# Any connection attempt using this config is monitored.\n"
            f"dev tun\n"
            f"proto {self._pick(['udp', 'tcp'])}\n"
            f"remote vpn.corp.local {self._rng.choice([1194, 443, 8443])}\n"
            f"resolv-retry infinite\n"
            f"nobind\n"
            f"persist-key\n"
            f"persist-tun\n"
            f"remote-cert-tls server\n"
            f"cipher {self._pick(['AES-256-CBC', 'AES-128-GCM', 'CHACHA20-POLY1305'])}\n"
            f"auth SHA256\n"
            f"auth-user-pass vpn-auth.txt\n"
            f"verb 3\n"
            f"mute 20\n"
            f"key-direction 1\n"
            f"<ca>\n"
            f"-----BEGIN CERTIFICATE-----\n"
            f"FAKE CA CERTIFICATE — HONEYPOT DECOY\n"
            f"{self._base64(64)}\n"
            f"-----END CERTIFICATE-----\n"
            f"</ca>\n"
            f"<cert>\n"
            f"-----BEGIN CERTIFICATE-----\n"
            f"FAKE CLIENT CERTIFICATE — HONEYPOT DECOY\n"
            f"{self._base64(48)}\n"
            f"-----END CERTIFICATE-----\n"
            f"</cert>\n"
            f"<key>\n"
            f"-----BEGIN PRIVATE KEY-----\n"
            f"HONEYPOT DECOY KEY\n"
            f"{self._base64(32)}\n"
            f"-----END PRIVATE KEY-----\n"
            f"</key>\n"
            f"<tls-auth>\n"
            f"-----BEGIN OpenVPN Static key V1-----\n"
            f"{self._hex(64)}\n"
            f"{self._hex(64)}\n"
            f"-----END OpenVPN Static key V1-----\n"
            f"</tls-auth>\n"
        )
        return {"vpn.ovpn": config}

    def generate_pgp_key(self) -> dict[str, str]:
        """Return a dict with a fake PGP private key block.

        Returns:
            ``{"pgp_private_key.asc": <PGP key block string>}``
        """
        user_id = f"Honeypot Decoy <decoy{self._rng.randint(1000, 9999)}@corp.local>"
        key_id = self._hex(16).upper()
        block = (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            f"Version: Honeypot Decoy v1.0\n"
            f"Comment: FAKE PGP KEY — DO NOT TRUST\n"
            f"\n"
            f"lQoYBF{self._base64(64)}\n"
            f"= {self._hex(4).upper()}\n"
            f"-----END PGP PRIVATE KEY BLOCK-----\n"
            f"\n"
            f"User-ID: {user_id}\n"
            f"Key-ID: 0x{key_id}\n"
            f"Created: {self._timestamp()}\n"
            f"Algorithm: {self._pick(['RSA-4096', 'Ed25519', 'ECC-384'])}\n"
            f"Fingerprint: {self._hex(40).upper()}\n"
        )
        return {"pgp_private_key.asc": block}

    def generate_docker_config(self) -> dict[str, str]:
        """Return a dict with a fake Docker ``config.json``.

        Returns:
            ``{"config.json": <JSON string>}``
        """
        config: dict[str, Any] = {
            "auths": {
                "https://index.docker.io/v1/": {
                    "auth": base64.b64encode(
                        f"deploy_user:{self._alnum(20)}".encode()
                    ).decode(),
                },
                "registry.corp.local:5000": {
                    "auth": base64.b64encode(
                        f"admin:{self._hex(16)}".encode()
                    ).decode(),
                },
                "ghcr.io": {
                    "auth": base64.b64encode(
                        f"ghp_{self._alnum(36)}".encode()
                    ).decode(),
                },
            },
            "HttpHeaders": {"User-Agent": "Docker-Client/24.0.7"},
            "experimental": "disabled",
            "credsStore": "wincred",
            "currentContext": "default",
            "_notice": "HONEYPOT DECOY — All registry credentials are synthetic.",
        }
        return {"config.json": json.dumps(config, indent=2)}

    def generate_git_config(self) -> dict[str, str]:
        """Return a dict with a fake ``.git/config`` file.

        Returns:
            ``{".git_config": <INI-style string>}``
        """
        config = (
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "\tfilemode = true\n"
            "\tbare = false\n"
            "\tlogallrefupdates = true\n"
            f"[remote \"origin\"]\n"
            f"\turl = https://github.com/corp-internal/{self._pick(['platform', 'backend', 'infra', 'secret-sauce'])}-{self._alnum(8)}.git\n"
            "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            f"[remote \"staging\"]\n"
            f"\turl = https://gitlab.corp.internal/{self._pick(['devops', 'backend', 'security'])}/deployment.git\n"
            "\tfetch = +refs/heads/*:refs/remotes/staging/*\n"
            f"[branch \"main\"]\n"
            "\tremote = origin\n"
            "\tmerge = refs/heads/main\n"
            f'[user]\n'
            f'\tname = {" ".join([self._pick(["Alice", "Bob", "Carol"]), self._pick(["Smith", "Jones", "Lee"])])}\n'
            f'\temail = developer@corp.local\n'
            f'[credential]\n'
            f'\thelper = store --file ~/.git-credentials\n'
            f'[url \"https://ghp_{self._alnum(36)}@github.com/\"]\n'
            f'\tinsteadOf = https://github.com/\n'
        )
        return {".git_config": config}

    def generate_env_file(self) -> dict[str, str]:
        """Return a dict with a fake ``.env`` file.

        Returns:
            ``{".env": <env file string>}``
        """
        env_vars = [
            "# HONEYPOT DECOY — Environment Configuration",
            "# All values below are fake and monitored.",
            "",
            "# Application",
            f"APP_ENV={self._pick(['production', 'staging'])}",
            f"APP_SECRET={self._hex(64)}",
            f"APP_URL=https://app.corp.local",
            f"APP_DEBUG={self._pick(['false', 'false', 'false', 'true'])}",
            "",
            "# Database",
            f"DATABASE_URL=postgresql://app_user:{self._hex(16)}@db.internal.corp.local:5432/app_prod?sslmode=require",
            f"DATABASE_POOL_SIZE={self._rng.choice([5, 10, 20])}",
            "",
            "# Redis",
            f"REDIS_URL=redis://:{self._hex(12)}@redis.internal.corp.local:6379/0",
            "",
            "# AWS",
            f"AWS_ACCESS_KEY_ID=DECOY_A_{self._alnum(16)}",
            f"AWS_SECRET_ACCESS_KEY={self._alnum(20)}+{self._alnum(16)}",
            f"AWS_REGION={self._pick(['us-east-1', 'us-west-2'])}",
            f"AWS_S3_BUCKET=corp-internal-{self._alnum(8)}",
            "",
            "# JWT",
            f"JWT_SECRET={self._hex(64)}",
            f"JWT_EXPIRY=3600",
            "",
            "# External Services",
            f"STRIPE_API_KEY=DECOY_s_{self._hex(24)}",
            f"SENDGRID_API_KEY=SG.{self._base64(16)}",
            f"GITHUB_TOKEN=ghp_{self._alnum(36)}",
            f"SLACK_WEBHOOK=https://hooks.slack.com/services/{self._hex(9)}/{self._hex(11)}/{self._hex(12)}",
            "",
            "# Encryption",
            f"ENCRYPTION_KEY={self._hex(32)}",
            f"HMAC_SECRET={self._hex(32)}",
            "",
            "# Monitoring",
            f"NEW_RELIC_LICENSE_KEY={self._hex(40)}",
            f"SENTRY_DSN=https://{self._hex(32)}@o{self._rng.randint(100000,999999)}.ingest.sentry.io/{self._rng.randint(1000000,9999999)}",
            "",
            "# Mail",
            f"SMTP_HOST=mail.corp.local",
            f"SMTP_PORT=587",
            f"SMTP_USER=noreply@corp.local",
            f"SMTP_PASS={self._alnum(16)}",
        ]
        return {".env": "\n".join(env_vars)}

    def generate_htpasswd(self) -> dict[str, str]:
        """Return a dict with a fake Apache htpasswd file.

        Returns:
            ``{".htpasswd": <htpasswd string>}``
        """
        users = [
            ("admin", self._alnum(16)),
            ("root", self._alnum(16)),
            ("webmaster", self._alnum(16)),
            ("developer", self._alnum(16)),
            ("jenkins", self._alnum(16)),
            ("deploy", self._alnum(16)),
            ("monitor", self._alnum(16)),
            ("backup", self._alnum(16)),
            ("administrator", self._alnum(16)),
            ("support", self._alnum(16)),
        ]
        lines: list[str] = []
        for username, password in users:
            h = hashlib.sha256(password.encode()).hexdigest()
            lines.append(f"{username}:$apr1${self._hex(8)}${h}:HONEYPOT DECOY")
        return {".htpasswd": "\n".join(lines)}

    def generate_shadow_file(self, usernames: list[str] | None = None) -> dict[str, str]:
        """Return a dict with a fake ``/etc/shadow`` file.

        Args:
            usernames: List of usernames to include.

        Returns:
            ``{"shadow": <shadow file string>}``
        """
        if usernames is None:
            usernames = ["root", "admin", "daemon", "bin", "sys", "sync", "mail", "www-data",
                         "backup", "operator", "nobody", "sshd", "mysql", "postgres", "git"]
        lines: list[str] = []
        for user in usernames:
            salt = self._hex(16)
            pwhash = hashlib.sha512(f"{user}:{salt}:fake_password".encode()).hexdigest()
            last_change = str(self._rng.randint(19000, 20000))
            min_age = "0"
            max_age = "99999"
            warn = "7"
            inactive = ""
            expire = ""
            lines.append(f"{user}:$6${salt}${pwhash}:{last_change}:{min_age}:{max_age}:{warn}:{inactive}:{expire}")
        return {"shadow": "\n".join(lines)}

    def generate_all(self) -> dict[str, str]:
        """Generate all fake files at once.

        Returns:
            A flat dict mapping filenames to string content.
        """
        result: dict[str, str] = {}
        for method_name in dir(self):
            if method_name.startswith("generate_") and method_name != "generate_all":
                method = getattr(self, method_name)
                try:
                    files = method()
                    if isinstance(files, dict):
                        result.update(files)
                except TypeError:
                    pass
        return result


class CanaryToken:
    """Generates and manages canary tokens — decoy credentials that trigger alerts on access.

    Tokens are stored in memory (dict) with optional database persistence
    via the ``db`` callable interface.
    """

    TOKEN_TYPES = frozenset({
        "aws_key", "password", "api_key", "database_conn",
        "secret_file", "url", "email", "custom",
    })

    def __init__(self, db: Optional[Any] = None) -> None:
        self._db = db
        self._tokens: dict[str, dict[str, Any]] = {}
        self._triggered: dict[str, list[dict[str, Any]]] = {}

    # ------------------------------------------------------------------
    # Token value generators
    # ------------------------------------------------------------------

    @staticmethod
    def _generate_id() -> str:
        return uuid.uuid4().hex[:16]

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _generate_value(self, token_type: str) -> str:
        rng = random.Random(os.urandom(16))
        if token_type == "aws_key":
            return f"DECOY_A_{''.join(rng.choices(string.ascii_uppercase + string.digits, k=16))}"
        elif token_type == "password":
            return f"canary_{''.join(rng.choices(string.ascii_letters + string.digits, k=20))}"
        elif token_type == "api_key":
            return f"sk-{''.join(rng.choices('0123456789abcdef', k=32))}"
        elif token_type == "database_conn":
            user = "canary_user"
            pw = ''.join(rng.choices(string.ascii_letters + string.digits, k=12))
            host = f"db-{rng.choice(['prod', 'stg', 'dev'])}-{rng.randint(1, 999)}.corp.local"
            return f"postgresql://{user}:{pw}@{host}:5432/canary_db"
        elif token_type == "secret_file":
            return hashlib.sha256(f"canary_secret_{rng.random()}".encode()).hexdigest()
        elif token_type == "url":
            return f"https://canary-{rng.randint(1000, 9999)}.corp.local/secret/{uuid.uuid4().hex}"
        elif token_type == "email":
            return f"canary+{uuid.uuid4().hex[:8]}@corp.local"
        else:
            return hashlib.sha256(f"custom_canary_{rng.random()}".encode()).hexdigest()

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    def create_token(
        self,
        token_type: str,
        name: str,
        payload: str = "",
    ) -> dict[str, Any]:
        """Create a new canary token.

        Args:
            token_type: One of ``TOKEN_TYPES``.
            name: Human-readable name for this token.
            payload: Optional extra data embedded with the token.

        Returns:
            A dict with ``token_id``, ``token_type``, ``name``,
            ``token_value``, ``created_at``, ``triggered``, ``trigger_count``.

        Raises:
            ValueError: If ``token_type`` is not recognised.
        """
        if token_type not in self.TOKEN_TYPES:
            msg = f"Unknown token type {token_type!r}. Valid: {sorted(self.TOKEN_TYPES)}"
            raise ValueError(msg)

        token_id = self._generate_id()
        token_value = self._generate_value(token_type)
        now = self._timestamp()

        entry: dict[str, Any] = {
            "token_id": token_id,
            "token_type": token_type,
            "name": name,
            "token_value": token_value,
            "payload": payload,
            "created_at": now,
            "triggered": False,
            "trigger_count": 0,
        }
        self._tokens[token_id] = entry
        self._triggered[token_id] = []

        if self._db is not None:
            try:
                self._db.insert("canary_tokens", entry)
            except Exception:
                pass

        return dict(entry)

    def get_tokens(self) -> list[dict[str, Any]]:
        """Return all created tokens."""
        return [dict(t) for t in self._tokens.values()]

    def get_token(self, token_id: str) -> Optional[dict[str, Any]]:
        """Return a single token by ID, or ``None``."""
        entry = self._tokens.get(token_id)
        return dict(entry) if entry else None

    # ------------------------------------------------------------------
    # Verification & alerting
    # ------------------------------------------------------------------

    def verify_access(
        self,
        token_value: str,
        source_ip: str,
        user_agent: str = "",
    ) -> dict[str, Any]:
        """Check whether a token has been accessed and record an alert.

        Args:
            token_value: The token string to look up.
            source_ip: IP address that accessed the token.
            user_agent: User-Agent string from the access.

        Returns:
            A dict with:
            - ``triggered`` (bool)
            - ``token_info`` (dict or None)
            - ``alert`` (dict or None)
        """
        token_id: Optional[str] = None
        for tid, tok in self._tokens.items():
            if tok["token_value"] == token_value:
                token_id = tid
                break

        if token_id is None:
            return {"triggered": False, "token_info": None, "alert": None}

        now = self._timestamp()
        tok = self._tokens[token_id]
        tok["triggered"] = True
        tok["trigger_count"] += 1

        alert: dict[str, Any] = {
            "alert_id": uuid.uuid4().hex[:12],
            "token_id": token_id,
            "token_name": tok["name"],
            "token_type": tok["token_type"],
            "source_ip": source_ip,
            "user_agent": user_agent,
            "timestamp": now,
            "severity": "HIGH",
            "message": f"Canary token '{tok['name']}' ({tok['token_type']}) was accessed from {source_ip}",
        }

        self._triggered[token_id].append({
            "timestamp": now,
            "source_ip": source_ip,
            "user_agent": user_agent,
        })

        if self._db is not None:
            try:
                self._db.insert("canary_alerts", alert)
            except Exception:
                pass

        return {
            "triggered": True,
            "token_info": dict(tok),
            "alert": alert,
        }

    def get_triggered_tokens(self) -> list[dict[str, Any]]:
        """Return all tokens that have been triggered, with access details."""
        result: list[dict[str, Any]] = []
        for tid, tok in self._tokens.items():
            if tok["triggered"]:
                entry = dict(tok)
                entry["access_events"] = list(self._triggered.get(tid, []))
                result.append(entry)
        return result

    def create_honeytoken_file(self, filename: str) -> dict[str, str]:
        """Create a file with an embedded canary token.

        Args:
            filename: Desired filename (used for display only).

        Returns:
            ``{filename: <file content>}`` with an embedded ``CANARY_TOKEN``
            marker.
        """
        token = self.create_token("secret_file", f"Honeytoken file: {filename}")
        content = (
            f"# HONEYPOT CANARY FILE — {filename}\n"
            f"# This file contains a tracked decoy token.\n"
            f"# Any access to this file will be logged and alerted.\n"
            f"\n"
            f"[HONEYPOT_METADATA]\n"
            f"canary_token_id = {token['token_id']}\n"
            f"created = {token['created_at']}\n"
            f"CANARY_TOKEN = {token['token_value']}\n"
            f"\n"
            f"[DUMMY_DATA]\n"
            f"api_endpoint = https://api.corp.internal/v2/restricted\n"
            f"internal_net = 10.88.{random.randint(0, 255)}.0/24\n"
            f"vpn_psk = {hashlib.md5(f'psk_{random.random()}'.encode()).hexdigest()}\n"
        )
        return {filename: content}

    def embed_in_document(self, content: str, token_id: str) -> str:
        """Embed a token reference into arbitrary document content.

        The token is inserted as an HTML/XML comment so it is invisible
        to casual readers but detectable via inspection.

        Args:
            content: Original document text.
            token_id: ID of an existing token.

        Returns:
            Content with an embedded canary reference comment.

        Raises:
            ValueError: If ``token_id`` does not exist.
        """
        tok = self._tokens.get(token_id)
        if tok is None:
            raise ValueError(f"Unknown token ID: {token_id}")

        comment = (
            f"\n<!-- HONEYPOT CANARY | "
            f"id={tok['token_id']} "
            f"type={tok['token_type']} "
            f"name={tok['name']} "
            f"value={tok['token_value']} "
            f"-->\n"
        )
        return content + comment

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate token statistics.

        Returns:
            Dict with ``total_tokens``, ``triggered_tokens``,
            ``trigger_rate``, ``by_type``, and ``recent_alerts``.
        """
        total = len(self._tokens)
        triggered = sum(1 for t in self._tokens.values() if t["triggered"])
        by_type: dict[str, int] = {}
        for t in self._tokens.values():
            tt = t["token_type"]
            by_type[tt] = by_type.get(tt, 0) + 1

        all_events: list[dict[str, Any]] = []
        for events in self._triggered.values():
            all_events.extend(events)
        all_events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

        return {
            "total_tokens": total,
            "triggered_tokens": triggered,
            "trigger_rate": round(triggered / total, 4) if total else 0.0,
            "by_type": by_type,
            "recent_alerts": all_events[:20],
        }


class FakeDownloadManager:
    """Manages fake downloadable files for the HTTP honeypot.

    Registers file paths with content generators and serves them on
    request, tracking how many times each file has been downloaded.
    """

    def __init__(self) -> None:
        self._downloads: dict[str, dict[str, Any]] = {}
        self._counter: dict[str, int] = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register_download(
        self,
        path: str,
        content_generator: Callable[[], str],
        filename: str,
        size_hint: str = "1MB",
    ) -> None:
        """Register a downloadable file.

        Args:
            path: URL path (e.g. ``"/download/config.xml"``).
            content_generator: Zero-argument callable returning content.
            filename: Human-friendly filename.
            size_hint: Approximate human-readable size for display.
        """
        self._downloads[path] = {
            "path": path,
            "filename": filename,
            "content_generator": content_generator,
            "size_hint": size_hint,
            "content_type": self._guess_mime(filename),
        }
        self._counter[path] = 0

    @staticmethod
    def _guess_mime(filename: str) -> str:
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        return {
            "xml": "application/xml",
            "sql": "text/plain",
            "txt": "text/plain",
            "tar": "application/gzip",
            "gz": "application/gzip",
            "ovpn": "application/x-openvpn-profile",
            "csv": "text/csv",
            "zip": "application/zip",
            "pdf": "application/pdf",
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "json": "application/json",
            "yml": "text/yaml",
            "yaml": "text/yaml",
            "key": "application/pgp-keys",
            "asc": "application/pgp-keys",
            "env": "text/plain",
        }.get(ext, "application/octet-stream")

    def get_default_downloads(self) -> None:
        """Register a set of common realistic fake downloads."""
        gen = FakeFileGenerator()

        self.register_download(
            "/download/config.xml",
            lambda: f"""<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <app name="WebPortal" version="4.2.1">
    <database>
      <host>db-primary.corp.local</host>
      <port>5432</port>
      <name>webportal_prod</name>
      <user>webapp_user</user>
      <password>{hashlib.md5(b"fake_config").hexdigest()}</password>
    </database>
    <api>
      <endpoint>https://api.corp.internal/v2</endpoint>
      <key>{hashlib.sha256(b"fake_api_key").hexdigest()}</key>
    </api>
  </app>
</configuration>""",
            "config.xml",
            "2KB",
        )

        self.register_download(
            "/download/database.sql",
            lambda: gen.generate_database_dump("production")["production.sql"],
            "database.sql",
            "8KB",
        )

        self.register_download(
            "/download/passwords.txt",
            lambda: "\n".join(
                f"{c['username']}:{c['password']}" for c in FAKE_CREDENTIALS
            ),
            "passwords.txt",
            "1KB",
        )

        self.register_download(
            "/download/keys.tar.gz",
            lambda: FakeDownloadManager.generate_tarball_content(
                gen.generate_all()
            ),
            "keys.tar.gz",
            "4KB",
        )

        self.register_download(
            "/download/vpn.ovpn",
            lambda: gen.generate_vpn_config()["vpn.ovpn"],
            "vpn.ovpn",
            "3KB",
        )

        self.register_download(
            "/download/credentials.csv",
            lambda: gen.generate_credentials()["credentials.csv"],
            "credentials.csv",
            "2KB",
        )

        self.register_download(
            "/download/backup.zip",
            lambda: base64.b64encode(
                json.dumps(gen.generate_all(), indent=2).encode()
            ).decode(),
            "backup.zip",
            "16KB",
        )

        self.register_download(
            "/download/source.tar.gz",
            lambda: FakeDownloadManager.generate_tarball_content({
                "src/main.py": "print('Hello from honeypot')",
                "src/utils.py": "# decoy utilities",
                "requirements.txt": "flask==2.3.0\nrequests==2.31.0",
                ".env": gen.generate_env_file()["." + "env"],
            }),
            "source.tar.gz",
            "12KB",
        )

        self.register_download(
            "/download/invoice.pdf",
            lambda: (
                "%PDF-1.4 HONEYPOT DECOY\n"
                "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
                "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
                "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]\n"
                "   /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\n"
                "endobj\n"
                "4 0 obj\n<< /Length 44 >>\nstream\n"
                "BT /F1 24 Tf 100 700 Td (INVOICE - DECOY) Tj ET\n"
                "endstream\nendobj\n"
                "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
                "xref\n0 6\n...\n"
                "trailer << /Size 6 /Root 1 0 R >>\n"
                "%%EOF"
            ),
            "invoice.pdf",
            "5KB",
        )

        self.register_download(
            "/download/employees.xlsx",
            lambda: (
                "HONEYPOT DECOY - Employee Data (CSV format)\n"
                "ID,Name,Department,Role,Salary,StartDate\n"
                + "\n".join(
                    f"{i},{self._pick(['Alice','Bob','Carol','Dave','Eve'])},"
                    f"{self._pick(['IT','HR','Finance','Eng','Sales'])},"
                    f"{self._pick(['Manager','Analyst','Engineer','Director'])},"
                    f"${self._rng.randint(60000, 180000)},{self._rng.randint(2015, 2024)}-{self._rng.randint(1,12):02d}-{self._rng.randint(1,28):02d}"
                    for i, _ in enumerate(range(50), start=1001)
                )
            ),
            "employees.xlsx",
            "6KB",
        )

    # ------------------------------------------------------------------
    # Serving
    # ------------------------------------------------------------------

    def serve_download(self, path: str) -> Optional[dict[str, Any]]:
        """Generate and return download data for the given path.

        Args:
            path: Requested download URL path.

        Returns:
            A dict with ``filename``, ``content``, ``content_type``,
            ``size``, ``size_display``, ``download_count``, or ``None``
            if the path is not registered.
        """
        entry = self._downloads.get(path)
        if entry is None:
            return None

        self._counter[path] = self._counter.get(path, 0) + 1
        content = entry["content_generator"]()
        size = len(content.encode("utf-8"))
        size_display = self._human_size(size)

        return {
            "filename": entry["filename"],
            "content": content,
            "content_type": entry["content_type"],
            "size": size,
            "size_display": size_display,
            "download_count": self._counter[path],
        }

    @staticmethod
    def _human_size(size: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                return f"{size:.1f}{unit}"
            size /= 1024
        return f"{size:.1f}TB"

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def get_stats(self) -> dict[str, Any]:
        """Return download statistics.

        Returns:
            Dict with ``total_downloads``, ``registered_files``,
            ``most_popular``, and ``per_file`` breakdown.
        """
        total = sum(self._counter.values())
        sorted_files = sorted(
            self._counter.items(),
            key=lambda x: x[1],
            reverse=True,
        )
        per_file: list[dict[str, Any]] = []
        for path, count in sorted_files:
            entry = self._downloads.get(path)
            if entry:
                per_file.append({
                    "path": path,
                    "filename": entry["filename"],
                    "download_count": count,
                    "size_hint": entry["size_hint"],
                })

        return {
            "total_downloads": total,
            "registered_files": len(self._downloads),
            "most_popular": per_file[0] if per_file else None,
            "per_file": per_file,
        }

    # ------------------------------------------------------------------
    # Tarball-like content
    # ------------------------------------------------------------------

    @staticmethod
    def generate_tarball_content(files: dict[str, str]) -> str:
        """Generate a base64-encoded concatenated archive-like blob.

        Each file is wrapped with plain-text markers simulating a tar
        structure.  The output is base64-encoded for realistic transport.

        Args:
            files: Dict mapping filenames to their contents.

        Returns:
            A base64-encoded string with file markers.
        """
        parts: list[str] = []
        for filename, content in files.items():
            header = f"--- BEGIN FILE: {filename} ---"
            footer = f"--- END FILE: {filename} ---"
            parts.append(f"{header}\n{content}\n{footer}")
        raw = "\n".join(parts)
        return base64.b64encode(raw.encode()).decode()


class MalwareUploadAnalyzer:
    """Analyse files uploaded to the honeypot for malicious content.

    All analysis is performed safely — no code is executed.
    Detection uses magic-byte signatures, entropy analysis,
    string pattern matching, and built-in YARA-like rules.
    """

    # Magic byte signatures
    MAGIC: list[tuple[str, bytes, str, str]] = [
        ("ELF", b"\x7fELF", "application/x-elf", "ELF executable"),
        ("PE", b"MZ", "application/x-dosexec", "PE executable"),
        ("Mach-O", b"\xfe\xed\xfac", "application/x-mach-binary", "Mach-O binary"),
        ("Mach-O (32)", b"\xce\xfa\xed\xfe", "application/x-mach-binary", "Mach-O binary"),
        ("Mach-O (64)", b"\xcf\xfa\xed\xfe", "application/x-mach-binary", "Mach-O binary"),
        ("PDF", b"%PDF", "application/pdf", "PDF document"),
        ("ZIP", b"PK\x03\x04", "application/zip", "ZIP archive"),
        ("GZIP", b"\x1f\x8b\x08", "application/gzip", "GZip archive"),
        ("TAR", b"ustar", "application/x-tar", "TAR archive"),
        ("Java class", b"\xca\xfe\xba\xbe", "application/java-vm", "Java class file"),
        ("PYC", b"\x6f\x0c\x0d\x0a", "application/x-python-bytecode", "Python bytecode"),
        ("BZ2", b"BZh", "application/x-bzip2", "BZip2 archive"),
        ("RIFF/AVI", b"RIFF", "video/x-msvideo", "AVI video"),
        ("PNG", b"\x89PNG", "image/png", "PNG image"),
        ("JPEG", b"\xff\xd8\xff", "image/jpeg", "JPEG image"),
    ]

    def __init__(self) -> None:
        self._upload_history: list[dict[str, Any]] = []
        self._rng = random.Random()

    # ------------------------------------------------------------------
    # Public analysis methods
    # ------------------------------------------------------------------

    def analyze_file(
        self,
        filename: str,
        content: bytes,
        source_ip: str,
    ) -> dict[str, Any]:
        """Perform a full analysis of a file upload.

        Args:
            filename: Original filename.
            content: Raw file bytes.
            source_ip: Uploader IP address.

        Returns:
            Analysis dict with hash, type, entropy, indicators,
            malicious score, verdict, YARA matches, and suggestions.
        """
        sha256 = hashlib.sha256(content).hexdigest()
        md5 = hashlib.md5(content).hexdigest()
        size = len(content)
        file_type, mime_type = self._detect_file_type(content)
        entropy = self._calculate_entropy(content)
        indicators = self._find_suspicious_indicators(content, filename)
        yara_matches = self._check_yara_rules(content)

        score = self._calculate_malicious_score(indicators, yara_matches, entropy, size)
        verdict = self._classify(score)
        actions = self._suggest_actions(verdict, indicators, yara_matches, file_type)

        analysis: dict[str, Any] = {
            "filename": filename,
            "size": size,
            "sha256": sha256,
            "md5": md5,
            "file_type": file_type,
            "mime_type": mime_type,
            "entropy": round(entropy, 4),
            "suspicious_indicators": indicators,
            "malicious_score": round(score, 4),
            "verdict": verdict,
            "yara_matches": yara_matches,
            "suggested_actions": actions,
            "source_ip": source_ip,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

        self._upload_history.append(analysis)
        return analysis

    def analyze_text_content(self, text: str, filename: str) -> dict[str, Any]:
        """Analyse a text-based upload (commands, scripts, etc.).

        Args:
            text: Text content.
            filename: Original filename (for type hints).

        Returns:
            Same structure as ``analyze_file``.
        """
        content = text.encode("utf-8")
        return self.analyze_file(filename, content, "0.0.0.0")

    # ------------------------------------------------------------------
    # Entropy
    # ------------------------------------------------------------------

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Return the Shannon entropy of the byte sequence (0 – 8)."""
        if not data:
            return 0.0
        freq: dict[int, int] = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        length = len(data)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    # ------------------------------------------------------------------
    # File-type detection
    # ------------------------------------------------------------------

    def _detect_file_type(self, data: bytes) -> tuple[str, str]:
        """Identify file type and MIME type from magic bytes.

        Returns:
            ``(file_type_label, mime_type)``.
        """
        if not data:
            return ("empty", "application/x-empty")

        for name, magic, mime, desc in self.MAGIC:
            if data.startswith(magic):
                return (desc, mime)

        # Scripts and text
        text_sample = data[:1024].decode("utf-8", errors="replace")

        if re.match(r'^#!\s*/', text_sample):
            return ("shell script", "text/x-shellscript")
        if re.match(r'^@echo\b', text_sample, re.IGNORECASE) or re.match(r'^echo\b', text_sample, re.IGNORECASE):
            return ("batch script", "text/x-bat")
        if re.match(r'^<\s*script', text_sample, re.IGNORECASE):
            return ("VBScript/JScript", "text/vbscript")
        if re.match(r'^<\?xml', text_sample):
            return ("XML document", "application/xml")
        if re.match(r'^{', text_sample) or re.match(r'^\[', text_sample):
            try:
                json.loads(text_sample)
                return ("JSON data", "application/json")
            except (json.JSONDecodeError, ValueError):
                pass

        # Check for high ratio of printable ASCII — assume text
        printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        if len(data) > 0 and printable / len(data) > 0.8:
            return ("text", "text/plain")

        return ("unknown/binary", "application/octet-stream")

    # ------------------------------------------------------------------
    # Suspicious indicator scanning
    # ------------------------------------------------------------------

    @staticmethod
    def _find_suspicious_indicators(
        data: bytes,
        filename: str,
    ) -> list[dict[str, Any]]:
        """Scan content for suspicious patterns.

        Returns:
            List of ``{type, severity, detail}`` dicts.
        """
        indicators: list[dict[str, Any]] = []
        text = data.decode("utf-8", errors="replace")

        # --- Executable headers ---
        if data.startswith(b"MZ"):
            indicators.append({
                "type": "executable_header",
                "severity": "HIGH",
                "detail": "PE (MZ) executable header detected",
            })
            # Check for extra PE sections
            pe_sections = re.findall(rb"\.(text|data|rsrc|rdata|pdata|reloc)\x00", data)
            if pe_sections:
                indicators.append({
                    "type": "pe_sections",
                    "severity": "MEDIUM",
                    "detail": f"PE sections: {b','.join(pe_sections).decode(errors='replace')}",
                })
        if data.startswith(b"\x7fELF"):
            indicators.append({
                "type": "executable_header",
                "severity": "HIGH",
                "detail": "ELF header detected",
            })
        if data[:4] in (b"\xfe\xed\xfac", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
            indicators.append({
                "type": "executable_header",
                "severity": "HIGH",
                "detail": "Mach-O binary header detected",
            })

        # --- Shellcode / hex-encoded payloads ---
        hex_sequences = re.findall(rb"(?:\\x[0-9a-fA-F]{2}){10,}", data)
        if hex_sequences:
            indicators.append({
                "type": "shellcode_pattern",
                "severity": "HIGH",
                "detail": f"Found {len(hex_sequences)} sequences of hex-encoded bytes (possible shellcode)",
            })

        # --- Base64 blobs ---
        b64_encoded = re.findall(rb"(?:[A-Za-z0-9+/]{4}){20,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", data)
        if b64_encoded:
            indicators.append({
                "type": "base64_blob",
                "severity": "MEDIUM",
                "detail": f"Found {len(b64_encoded)} large base64-encoded blocks",
            })

        # --- URLs ---
        urls = re.findall(rb"https?://[^\s'\">\]]+", data)
        if urls:
            indicators.append({
                "type": "urls",
                "severity": "LOW",
                "detail": f"Found {len(urls)} URLs: {urls[:3]}",
            })

        # --- IP addresses ---
        ips = re.findall(rb"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)", data)
        if ips:
            indicators.append({
                "type": "ip_addresses",
                "severity": "LOW",
                "detail": f"Found {len(ips)} IP addresses: {ips[:3]}",
            })

        # --- PowerShell commands ---
        ps_patterns = re.findall(
            rb"(?:powershell|pwsh|Invoke-|IEX\s*\(|DownloadString|FromBase64String|Start-Process|New-Object Net\.WebClient)",
            data, re.IGNORECASE,
        )
        if ps_patterns:
            indicators.append({
                "type": "powershell",
                "severity": "HIGH",
                "detail": f"PowerShell indicators: {ps_patterns[:5]}",
            })

        # --- Shell commands ---
        shell_cmds = re.findall(
            rb"(?:/bin/sh|/bin/bash|wget\s+|curl\s+|chmod\s+\+x|mkfifo|nohup\s+|setsid\s+)",
            data, re.IGNORECASE,
        )
        if shell_cmds:
            indicators.append({
                "type": "shell_commands",
                "severity": "MEDIUM",
                "detail": f"Shell command indicators: {shell_cmds[:5]}",
            })

        # --- Macros (VBA, Office) ---
        if b"Auto_Open" in data or b"AutoOpen" in data or b"Workbook_Open" in data:
            indicators.append({
                "type": "macro",
                "severity": "HIGH",
                "detail": "Auto-executing macro detected (Auto_Open / Workbook_Open)",
            })
        if b"Sub " in data and (b"Shell(" in data or b"CreateObject" in data):
            indicators.append({
                "type": "macro",
                "severity": "HIGH",
                "detail": "VBA macro with Shell/CreateObject detected",
            })

        # --- Suspicious filename extensions ---
        suspicious_exts = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs",
                          ".js", ".jse", ".wsf", ".hta", ".cpl", ".jar")
        lower_name = filename.lower()
        if lower_name.endswith(suspicious_exts):
            indicators.append({
                "type": "suspicious_extension",
                "severity": "MEDIUM",
                "detail": f"File extension {filename.rsplit('.', 1)[-1]} is commonly used for malware delivery",
            })

        # --- Embedded null bytes (packer indicator) ---
        if data.count(b"\x00") > len(data) * 0.3:
            indicators.append({
                "type": "null_bytes",
                "severity": "MEDIUM",
                "detail": f"High proportion of null bytes ({data.count(b'\\x00')}/{len(data)}) — possible packed binary",
            })

        # --- Suspicious strings ---
        sus_strings = [b"GetSystem", b"VirtualAlloc", b"WriteProcessMemory",
                       b"CreateRemoteThread", b"LoadLibraryA", b"GetProcAddress",
                       b"WinExec", b"ShellExecute", b"CryptoAPI", b"CryptDecrypt"]
        found_sus = [s for s in sus_strings if s in data]
        if found_sus:
            indicators.append({
                "type": "suspicious_strings",
                "severity": "HIGH",
                "detail": f"API/memory manipulation strings: {found_sus}",
            })

        # --- Obfuscated eval patterns ---
        if re.search(rb"eval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)", text.encode(), re.IGNORECASE):
            indicators.append({
                "type": "obfuscation",
                "severity": "HIGH",
                "detail": "Obfuscated PHP eval() with decoding functions",
            })

        return indicators

    # ------------------------------------------------------------------
    # Built-in YARA-like rules
    # ------------------------------------------------------------------

    @staticmethod
    def _check_yara_rules(data: bytes) -> list[dict[str, Any]]:
        """Apply built-in YARA-like pattern rules.

        Returns:
            List of matched rule dicts with ``rule_name``, ``severity``,
            and ``description``.
        """
        matches: list[dict[str, Any]] = []
        text = data.decode("utf-8", errors="replace").lower()

        # Rule: Known crypto-miner coinhive
        if b"coinhive" in data or b"miner" in data and b"cryptonight" in data:
            matches.append({
                "rule_name": "cryptominer_coinhive",
                "severity": "HIGH",
                "description": "Coinhive / crypto-miner script detected",
            })

        # Rule: Meterpreter reverse shell
        if b"meterpreter" in data or (b"reverse_tcp" in data and b"payload" in data):
            matches.append({
                "rule_name": "meterpreter_reverse_shell",
                "severity": "CRITICAL",
                "description": "Metasploit Meterpreter reverse shell payload",
            })

        # Rule: Anonymous FTP / brute force tools
        if b"hydra" in data or b"medusa" in data or b"nmap" in data:
            matches.append({
                "rule_name": "attack_tool_ref",
                "severity": "MEDIUM",
                "description": "Reference to known attack tool",
            })

        # Rule: C2 beaconing pattern
        if re.search(rb"(http|https)://\d+\.\d+\.\d+\.\d+/(?:gate|beacon|poll|command)", data):
            matches.append({
                "rule_name": "c2_beacon_url",
                "severity": "CRITICAL",
                "description": "Potential C2 beacon URL pattern",
            })

        # Rule: Ransomware notes
        if b"ransom" in text.encode() or b"your files" in data or b"decrypt" in data and b"bitcoin" in data:
            matches.append({
                "rule_name": "ransomware_note",
                "severity": "CRITICAL",
                "description": "Ransomware note / decryption demand detected",
            })

        # Rule: Web shell
        if re.search(rb'<%\s*(eval|execute|run|cmd)\s*\(', data, re.IGNORECASE):
            matches.append({
                "rule_name": "webshell_asp",
                "severity": "CRITICAL",
                "description": "ASP web shell — server-side code execution",
            })
        if re.search(rb'<?php\s*(system|exec|shell_exec|passthru|eval|assert)\s*\(', data, re.IGNORECASE):
            matches.append({
                "rule_name": "webshell_php",
                "severity": "CRITICAL",
                "description": "PHP web shell — remote code execution function",
            })
        if b"<?=" in data and b"$_" in data:
            matches.append({
                "rule_name": "webshell_php_short",
                "severity": "HIGH",
                "description": "PHP web shell (short tag with variable interpolation)",
            })

        # Rule: Reverse shell one-liners
        if re.search(rb'(?:bash|sh)\s+-i\s*[>&].*(?:/dev/tcp|/dev/udp)', data):
            matches.append({
                "rule_name": "bash_reverse_shell",
                "severity": "CRITICAL",
                "description": "Bash reverse shell one-liner",
            })

        # Rule: Python reverse shell
        if b"import socket" in data and b"subprocess" in data and b"connect" in data:
            matches.append({
                "rule_name": "python_reverse_shell",
                "severity": "CRITICAL",
                "description": "Python reverse shell script",
            })

        # Rule: Encrypted/packed payload
        if data[:4] not in (b"\x7fELF", b"MZ\x90\x00") and len(data) > 100:
            entropy_val = MalwareUploadAnalyzer._calculate_entropy(data)
            if entropy_val > 7.5:
                matches.append({
                    "rule_name": "high_entropy_payload",
                    "severity": "HIGH",
                    "description": f"Entropy {entropy_val:.2f} — likely encrypted or packed payload",
                })

        return matches

    # ------------------------------------------------------------------
    # Scoring & verdict
    # ------------------------------------------------------------------

    @staticmethod
    def _calculate_malicious_score(
        indicators: list[dict[str, Any]],
        yara_matches: list[dict[str, Any]],
        entropy: float,
        size: int,
    ) -> float:
        """Calculate a maliciousness score between 0.0 and 1.0.

        Weights:
          - Each indicator: LOW=0.05, MEDIUM=0.10, HIGH=0.18, CRITICAL=0.30
          - Each YARA match: 0.15
          - High entropy (>7.0): +0.15
          - Very high entropy (>7.5): +0.25
        """
        severity_weights = {"LOW": 0.05, "MEDIUM": 0.10, "HIGH": 0.18, "CRITICAL": 0.30}
        score = 0.0

        for ind in indicators:
            score += severity_weights.get(ind.get("severity", "LOW"), 0.05)

        for _ in yara_matches:
            score += 0.15

        if entropy > 7.5:
            score += 0.25
        elif entropy > 7.0:
            score += 0.15

        # Bonus for executable + small size (typical dropper)
        has_pe = any(
            ind["type"] == "executable_header" for ind in indicators
        )
        if has_pe and size < 512_000:
            score += 0.10

        return min(score, 1.0)

    @staticmethod
    def _classify(score: float) -> str:
        """Map a numeric score to a human verdict."""
        if score >= 0.8:
            return "malicious"
        elif score >= 0.5:
            return "likely_malicious"
        elif score >= 0.2:
            return "suspicious"
        return "clean"

    @staticmethod
    def _suggest_actions(
        verdict: str,
        indicators: list[dict[str, Any]],
        yara_matches: list[dict[str, Any]],
        file_type: str,
    ) -> list[str]:
        """Generate suggested actions based on analysis results."""
        actions: list[str] = []

        if verdict == "malicious":
            actions.append("Block source IP immediately")
            actions.append("Quarantine file — do not open")
            actions.append("Escalate to SOC for incident response")
        elif verdict == "likely_malicious":
            actions.append("Flag file for manual review")
            actions.append("Monitor source IP for further activity")
        elif verdict == "suspicious":
            actions.append("Log full payload for analysis")
            actions.append("Review in low-priority queue")

        if any("executable" in ind["type"] for ind in indicators):
            actions.append("Scan with up-to-date antivirus engine")
        if any("shellcode" in ind["type"] for ind in indicators):
            actions.append("Extract and sandbox-analyse embedded payload")
        if any("macro" in ind["type"] for ind in indicators):
            actions.append("Disable macros in office documents")
        if any("C2" in y.get("rule_name", "") for y in yara_matches):
            actions.append("Extract C2 URL and add to blocklist")

        if not actions:
            actions.append("Log and archive — file appears benign")

        return actions

    # ------------------------------------------------------------------
    # Statistics & alerting
    # ------------------------------------------------------------------

    def get_upload_stats(self) -> dict[str, Any]:
        """Return upload analysis statistics.

        Returns:
            Dict with total uploads, verdict counts, top indicators,
            and most recent analysis.
        """
        total = len(self._upload_history)
        if total == 0:
            return {
                "total_uploads": 0,
                "verdict_counts": {},
                "top_indicators": [],
                "average_score": 0.0,
                "recent": [],
            }

        verdict_counts: dict[str, int] = {}
        all_indicators: list[str] = []
        scores: list[float] = []

        for a in self._upload_history:
            v = a.get("verdict", "clean")
            verdict_counts[v] = verdict_counts.get(v, 0) + 1
            scores.append(a.get("malicious_score", 0.0))
            for ind in a.get("suspicious_indicators", []):
                all_indicators.append(ind["type"])

        indicator_freq: dict[str, int] = {}
        for ind in all_indicators:
            indicator_freq[ind] = indicator_freq.get(ind, 0) + 1
        top = sorted(indicator_freq.items(), key=lambda x: x[1], reverse=True)[:10]

        recent = sorted(
            self._upload_history,
            key=lambda a: a.get("analyzed_at", ""),
            reverse=True,
        )[:20]

        return {
            "total_uploads": total,
            "verdict_counts": verdict_counts,
            "top_indicators": [{"type": t, "count": c} for t, c in top],
            "average_score": round(sum(scores) / len(scores), 4),
            "recent": recent,
        }

    @staticmethod
    def generate_alert(analysis: dict[str, Any]) -> dict[str, Any]:
        """Generate a SOC-ready alert from an analysis result.

        Args:
            analysis: The dict returned by ``analyze_file``.

        Returns:
            An alert dict suitable for display or forwarding.
        """
        verdict = analysis.get("verdict", "clean")
        severity_map = {
            "clean": "INFO",
            "suspicious": "LOW",
            "likely_malicious": "MEDIUM",
            "malicious": "CRITICAL",
        }

        return {
            "alert_id": f"UPLOAD-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": severity_map.get(verdict, "INFO"),
            "title": f"File Upload Analysis: {analysis.get('filename', 'unknown')}",
            "verdict": verdict,
            "score": analysis.get("malicious_score", 0.0),
            "source_ip": analysis.get("source_ip", "0.0.0.0"),
            "sha256": analysis.get("sha256", ""),
            "file_type": analysis.get("file_type", ""),
            "entropy": analysis.get("entropy", 0.0),
            "indicator_count": len(analysis.get("suspicious_indicators", [])),
            "yara_matches": analysis.get("yara_matches", []),
            "suggested_actions": analysis.get("suggested_actions", []),
            "message": (
                f"{verdict.upper()} — {analysis.get('filename', '?')} uploaded from "
                f"{analysis.get('source_ip', '?')} "
                f"(SHA256: {analysis.get('sha256', '?')[:16]}...)"
            ),
        }
