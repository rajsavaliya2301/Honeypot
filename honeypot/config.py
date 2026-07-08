"""
Configuration module for the Honeypot.

Loads and validates YAML configuration with sensible defaults.
Supports runtime access to all honeypot settings.
Supports both old flat config format and new nested format.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "honeypot.yaml"


class ConfigError(Exception):
    """Raised when configuration loading or validation fails."""


class HoneypotConfig:
    """Thread-safe configuration holder with attribute-style access.

    Attributes:
        data: The raw configuration dictionary (normalised to nested format).
    """

    def __init__(self, config_path: Optional[Path] = None) -> None:
        self._path = config_path or DEFAULT_CONFIG_PATH
        self.data: Dict[str, Any] = self._load()

    def _load(self) -> Dict[str, Any]:
        path = self._path
        if not path.exists():
            raise ConfigError(f"Configuration file not found: {path}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                config: Dict[str, Any] = yaml.safe_load(f)
        except (yaml.YAMLError, IOError) as e:
            raise ConfigError(f"Failed to load configuration: {e}") from e

        if not isinstance(config, dict):
            raise ConfigError("Configuration must be a top-level mapping")

        config = self._normalise(config)
        self._validate(config)
        return config

    def _normalise(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Normalise old flat config format into the new nested format."""
        if "honeypot" in config and isinstance(config["honeypot"], dict):
            return config

        # Old flat format — wrap into new structure
        normalised: Dict[str, Any] = {
            "honeypot": {
                "name": config.get("name", "Honeypot"),
                "version": config.get("version", "1.0.0"),
                "data_dir": config.get("general", {}).get("data_dir", "data"),
                "services": {},
                "intelligence": {
                    "enabled": True,
                    "mitre_mapping": True,
                    "attack_classification": True,
                    "threat_scoring": True,
                    "behavioral_fingerprinting": True,
                    "campaign_correlation": True,
                },
                "ioc": {"enabled": True},
                "geoip": {"enabled": True},
                "session": {"recording": True},
                "streaming": {"enabled": False, "host": "127.0.0.1", "port": 8765},
                "dashboard": {"enabled": True, "host": "127.0.0.1", "port": 8501, "refresh_interval": 3, "theme": "dark", "world_map": True, "live_view": True, "soc_layout": True},
                "content": {"fake_files": True, "canary_tokens": True, "fake_downloads": True, "upload_analysis": True},
                "reporting": {"auto_generate": True, "formats": ["json", "html", "csv"], "evidence_collection": True, "export_stix": True, "export_openioc": True, "export_yara": True},
                "analytics": {"enabled": True, "trends_days": 30, "auto_search_index": True},
                "logging": {"level": "INFO", "file": "data/honeypot.log", "json": True, "console": True},
                "database": {"path": "data/attacks.db", "backup_enabled": True, "backup_interval_hours": 24},
            }
        }

        hp = normalised["honeypot"]

        for svc in ("ssh", "http", "ftp", "telnet"):
            if svc in config and isinstance(config[svc], dict):
                hp["services"][svc] = dict(config[svc])
            else:
                hp["services"][svc] = {"enabled": True}

        if "dashboard" in config:
            hp["dashboard"].update(config["dashboard"])
        if "streaming" in config:
            hp["streaming"].update(config["streaming"])
        if "content" in config:
            hp["content"].update(config["content"])
        if "reporting" in config:
            hp["reporting"].update(config["reporting"])
        if "analytics" in config:
            hp["analytics"].update(config["analytics"])
        if "ioc" in config:
            hp["ioc"].update(config["ioc"])
        if "geoip" in config:
            hp["geoip"].update(config["geoip"])
        if "session" in config:
            hp["session"].update(config["session"])
        if "intelligence" in config:
            hp["intelligence"].update(config["intelligence"])
        if "secret_access" in config and isinstance(config["secret_access"], dict):
            hp["secret_access"] = config["secret_access"]

        return normalised

    def _validate(self, config: Dict[str, Any]) -> None:
        errors: list[str] = []
        hp = config.get("honeypot", {})

        if not isinstance(hp, dict):
            errors.append("'honeypot' must be a mapping")
            if errors:
                raise ConfigError("Configuration validation failed:\n  " + "\n  ".join(errors))
            return

        services = hp.get("services", {})
        if not isinstance(services, dict):
            errors.append("'honeypot.services' must be a mapping")
        else:
            for svc_name in ("ssh", "http", "ftp", "telnet"):
                svc = services.get(svc_name, {})
                if isinstance(svc, dict):
                    port = svc.get("bind_port", svc.get("port", None))
                    if port is not None and (not isinstance(port, int) or not (1 <= port <= 65535)):
                        errors.append(f"honeypot.services.{svc_name}.bind_port must be an integer 1-65535")

        streaming = hp.get("streaming", {})
        if isinstance(streaming, dict):
            sport = streaming.get("port", 8765)
            if not isinstance(sport, int) or not (1 <= sport <= 65535):
                errors.append("honeypot.streaming.port must be an integer 1-65535")

        dashboard = hp.get("dashboard", {})
        if isinstance(dashboard, dict):
            dport = dashboard.get("port", 8501)
            if not isinstance(dport, int) or not (1 <= dport <= 65535):
                errors.append("honeypot.dashboard.port must be an integer 1-65535")

        reporting = hp.get("reporting", {})
        if isinstance(reporting, dict):
            formats = reporting.get("formats", [])
            if not isinstance(formats, list):
                errors.append("honeypot.reporting.formats must be a list")

        if errors:
            raise ConfigError("Configuration validation failed:\n  " + "\n  ".join(errors))

    def get(self, *keys: str, default: Any = None) -> Any:
        """Deep-get a config value using dot-separated keys.

        Checks the nested 'honeypot' structure first, then falls back
        to old flat keys for backward compatibility.

        Args:
            *keys: Dot-separated key path (e.g. 'ssh', 'port').
            default: Value returned if key path not found.

        Returns:
            The configuration value or default.
        """
        if len(keys) == 0:
            return self.data

        # Try new nested format with honeypot prefix
        if keys[0] != "honeypot":
            nested = self.data.get("honeypot", {})
            current = nested
            for key in keys:
                if isinstance(current, dict):
                    current = current.get(key)
                else:
                    current = None
                    break
            if current is not None:
                return current

        # Fallback: direct traversal
        current: Any = self.data
        for key in keys:
            if isinstance(current, dict):
                current = current.get(key)
            else:
                return default
        return current if current is not None else default

    # ------------------------------------------------------------------
    # Intelligence properties
    # ------------------------------------------------------------------

    @property
    def intel_enabled(self) -> bool:
        return self.get("intelligence", "enabled", default=True)

    @property
    def mitre_mapping_enabled(self) -> bool:
        return self.get("intelligence", "mitre_mapping", default=True)

    @property
    def classification_enabled(self) -> bool:
        return self.get("intelligence", "attack_classification", default=True)

    @property
    def threat_scoring_enabled(self) -> bool:
        return self.get("intelligence", "threat_scoring", default=True)

    @property
    def fingerprinting_enabled(self) -> bool:
        return self.get("intelligence", "behavioral_fingerprinting", default=True)

    @property
    def campaign_enabled(self) -> bool:
        return self.get("intelligence", "campaign_correlation", default=True)

    # ------------------------------------------------------------------
    # IOC / GeoIP properties
    # ------------------------------------------------------------------

    @property
    def ioc_enabled(self) -> bool:
        return self.get("ioc", "enabled", default=True)

    @property
    def geoip_enabled(self) -> bool:
        return self.get("geoip", "enabled", default=True)

    # ------------------------------------------------------------------
    # Session properties
    # ------------------------------------------------------------------

    @property
    def session_recording_enabled(self) -> bool:
        return self.get("session", "recording", default=True)

    # ------------------------------------------------------------------
    # Streaming properties
    # ------------------------------------------------------------------

    @property
    def streaming_enabled(self) -> bool:
        return self.get("streaming", "enabled", default=False)

    @property
    def streaming_host(self) -> str:
        return self.get("streaming", "host", default="127.0.0.1")

    @property
    def streaming_port(self) -> int:
        return self.get("streaming", "port", default=8765)

    # ------------------------------------------------------------------
    # Dashboard properties
    # ------------------------------------------------------------------

    @property
    def dashboard_enabled(self) -> bool:
        return self.get("dashboard", "enabled", default=True)

    @property
    def dashboard_port(self) -> int:
        return self.get("dashboard", "port", default=8501)

    @property
    def dashboard_refresh_interval(self) -> int:
        return self.get("dashboard", "refresh_interval", default=3)

    @property
    def dashboard_theme(self) -> str:
        return self.get("dashboard", "theme", default="dark")

    @property
    def world_map_enabled(self) -> bool:
        return self.get("dashboard", "world_map", default=True)

    @property
    def live_view_enabled(self) -> bool:
        return self.get("dashboard", "live_view", default=True)

    @property
    def soc_layout_enabled(self) -> bool:
        return self.get("dashboard", "soc_layout", default=True)

    # ------------------------------------------------------------------
    # Content properties
    # ------------------------------------------------------------------

    @property
    def content_fake_files(self) -> bool:
        return self.get("content", "fake_files", default=True)

    @property
    def content_canary_tokens(self) -> bool:
        return self.get("content", "canary_tokens", default=True)

    @property
    def content_fake_downloads(self) -> bool:
        return self.get("content", "fake_downloads", default=True)

    @property
    def content_upload_analysis(self) -> bool:
        return self.get("content", "upload_analysis", default=True)

    # ------------------------------------------------------------------
    # Reporting properties
    # ------------------------------------------------------------------

    @property
    def reporting_enabled(self) -> bool:
        return self.get("reporting", "auto_generate", default=True)

    @property
    def reporting_formats(self) -> List[str]:
        fmts = self.get("reporting", "formats", default=["json", "html", "csv"])
        return fmts if isinstance(fmts, list) else ["json", "html", "csv"]

    @property
    def evidence_enabled(self) -> bool:
        return self.get("reporting", "evidence_collection", default=True)

    @property
    def export_stix(self) -> bool:
        return self.get("reporting", "export_stix", default=True)

    @property
    def export_openioc(self) -> bool:
        return self.get("reporting", "export_openioc", default=True)

    @property
    def export_yara(self) -> bool:
        return self.get("reporting", "export_yara", default=True)

    # ------------------------------------------------------------------
    # Analytics properties
    # ------------------------------------------------------------------

    @property
    def analytics_enabled(self) -> bool:
        return self.get("analytics", "enabled", default=True)

    @property
    def analytics_trends_days(self) -> int:
        return self.get("analytics", "trends_days", default=30)

    @property
    def search_index_enabled(self) -> bool:
        return self.get("analytics", "auto_search_index", default=True)

    # ------------------------------------------------------------------
    # Legacy / general properties
    # ------------------------------------------------------------------

    @property
    def data_dir(self) -> Path:
        return Path(self.get("data_dir", default="data"))

    @property
    def log_dir(self) -> Path:
        return Path(self.get("logging", "file", default="logs")).parent if self.get("logging", "file") else Path("logs")

    @property
    def log_level(self) -> str:
        return self.get("logging", "level", default="INFO")

    # ------------------------------------------------------------------
    # Legacy service properties
    # ------------------------------------------------------------------

    @property
    def ssh_enabled(self) -> bool:
        return self.get("services", "ssh", "enabled", default=True)

    @property
    def ssh_port(self) -> int:
        return self.get("services", "ssh", "bind_port", default=2222)

    @property
    def http_enabled(self) -> bool:
        return self.get("services", "http", "enabled", default=True)

    @property
    def http_port(self) -> int:
        return self.get("services", "http", "bind_port", default=8080)

    # ------------------------------------------------------------------
    # Service config getters
    # ------------------------------------------------------------------

    def get_ssh_config(self) -> Dict[str, Any]:
        base = {
            "enabled": self.ssh_enabled,
            "port": self.ssh_port,
            "host": "0.0.0.0",
            "host_key": "data/server.key",
            "username": "root",
            "password": "secret",
            "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",
            "max_auth_tries": 6,
        }
        svc = self.get("services", "ssh", default={})
        if isinstance(svc, dict):
            for k in ("host", "bind_host", "host_key", "username", "password", "banner", "max_auth_tries"):
                if k.startswith("bind_"):
                    mapped = k.replace("bind_", "")
                    if mapped in svc:
                        base[mapped] = svc[mapped]
                elif k in svc:
                    base[k] = svc[k]
            if "bind_port" in svc:
                base["port"] = svc["bind_port"]
        return base

    def get_http_config(self) -> Dict[str, Any]:
        base = {
            "enabled": self.http_enabled,
            "port": self.http_port,
            "host": "0.0.0.0",
            "server_header": "Apache/2.4.57 (Ubuntu)",
            "fake_files": True,
            "fake_downloads": True,
            "canary_tokens": True,
        }
        svc = self.get("services", "http", default={})
        if isinstance(svc, dict):
            for k in ("host", "bind_host", "server_header", "fake_files", "fake_downloads", "canary_tokens"):
                if k.startswith("bind_"):
                    mapped = k.replace("bind_", "")
                    if mapped in svc:
                        base[mapped] = svc[mapped]
                elif k in svc:
                    base[k] = svc[k]
            if "bind_port" in svc:
                base["port"] = svc["bind_port"]
        return base

    def get_ftp_config(self) -> Dict[str, Any]:
        base = {
            "enabled": True,
            "port": 2121,
            "host": "0.0.0.0",
            "banner": "220 ProFTPD 1.3.5 Server ready",
            "anonymous_access": True,
            "fake_filesystem": True,
        }
        svc = self.get("services", "ftp", default={})
        if isinstance(svc, dict):
            for k in ("host", "bind_host", "banner", "anonymous_access", "fake_filesystem"):
                if k.startswith("bind_"):
                    mapped = k.replace("bind_", "")
                    if mapped in svc:
                        base[mapped] = svc[mapped]
                elif k in svc:
                    base[k] = svc[k]
            if "bind_port" in svc:
                base["port"] = svc["bind_port"]
            elif "port" in svc:
                base["port"] = svc["port"]
        return base

    def get_telnet_config(self) -> Dict[str, Any]:
        base = {
            "enabled": True,
            "port": 2323,
            "host": "0.0.0.0",
            "banner": "Ubuntu 22.04 LTS",
            "username": "admin",
            "password": "admin",
        }
        svc = self.get("services", "telnet", default={})
        if isinstance(svc, dict):
            for k in ("host", "bind_host", "banner", "username", "password"):
                if k.startswith("bind_"):
                    mapped = k.replace("bind_", "")
                    if mapped in svc:
                        base[mapped] = svc[mapped]
                elif k in svc:
                    base[k] = svc[k]
            if "bind_port" in svc:
                base["port"] = svc["bind_port"]
            elif "port" in svc:
                base["port"] = svc["port"]
        return base

    # ------------------------------------------------------------------
    # Full config export
    # ------------------------------------------------------------------

    def as_dict(self) -> Dict[str, Any]:
        """Return the full configuration as a dictionary."""
        return dict(self.data)
