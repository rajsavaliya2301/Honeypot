"""Tests for the Honeypot configuration module."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

from honeypot.config import ConfigError, HoneypotConfig


def _write_config(data: Dict[str, Any]) -> Path:
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8")
    yaml.dump(data, tmp)
    tmp.close()
    return Path(tmp.name)


@pytest.fixture
def minimal_nested_config() -> Path:
    return _write_config({
        "honeypot": {
            "name": "TestHoneypot",
            "version": "2.0.0",
            "services": {
                "ssh": {"enabled": True, "bind_port": 2222},
                "http": {"enabled": True, "bind_port": 8080},
            },
        },
    })


@pytest.fixture
def minimal_flat_config() -> Path:
    return _write_config({
        "name": "FlatHoneypot",
        "version": "1.0.0",
        "ssh": {"enabled": True, "port": 2222},
        "http": {"enabled": True, "port": 8080},
    })


@pytest.fixture
def full_config() -> Path:
    return _write_config({
        "honeypot": {
            "name": "FullHoneypot",
            "version": "3.0.0",
            "data_dir": "/data/honeypot",
            "services": {
                "ssh": {"enabled": True, "bind_port": 2222, "host_key": "/keys/server.key", "max_auth_tries": 10},
                "http": {"enabled": True, "bind_port": 8080, "server_header": "Apache/2.4", "fake_files": False},
                "ftp": {"enabled": False, "bind_port": 21},
                "telnet": {"enabled": True, "bind_port": 2323},
            },
            "intelligence": {
                "enabled": False,
                "mitre_mapping": False,
                "threat_scoring": False,
            },
            "ioc": {"enabled": False},
            "geoip": {"enabled": False},
            "session": {"recording": False},
            "streaming": {"enabled": True, "host": "0.0.0.0", "port": 9999},
            "dashboard": {"enabled": False, "port": 8501, "refresh_interval": 5, "theme": "light", "world_map": False, "live_view": False, "soc_layout": False},
            "content": {"fake_files": False, "canary_tokens": False, "fake_downloads": False, "upload_analysis": False},
            "reporting": {"auto_generate": False, "formats": ["json"], "evidence_collection": False, "export_stix": False, "export_openioc": False, "export_yara": False},
            "analytics": {"enabled": False, "trends_days": 7, "auto_search_index": False},
            "logging": {"level": "DEBUG", "file": "/var/log/honeypot.log", "json": False, "console": True},
            "database": {"path": "/data/attacks.db", "backup_enabled": False, "backup_interval_hours": 48},
        },
    })


class TestHoneypotConfig:
    def test_load_nested_config(self, minimal_nested_config: Path) -> None:
        config = HoneypotConfig(minimal_nested_config)
        assert config.data["honeypot"]["name"] == "TestHoneypot"

    def test_load_flat_config_normalises(self, minimal_flat_config: Path) -> None:
        config = HoneypotConfig(minimal_flat_config)
        assert "honeypot" in config.data
        assert config.data["honeypot"]["name"] == "FlatHoneypot"
        assert "ssh" in config.data["honeypot"]["services"]

    def test_file_not_found(self) -> None:
        with pytest.raises(ConfigError, match="not found"):
            HoneypotConfig(Path("/nonexistent/path/config.yaml"))

    def test_invalid_yaml(self) -> None:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8")
        tmp.write("{invalid: yaml: unclosed")
        tmp.close()
        path = Path(tmp.name)
        with pytest.raises(ConfigError, match="Failed to load"):
            HoneypotConfig(path)

    def test_non_dict_root(self) -> None:
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8")
        yaml.dump(["list", "not", "dict"], tmp)
        tmp.close()
        path = Path(tmp.name)
        with pytest.raises(ConfigError, match="top-level mapping"):
            HoneypotConfig(path)

    def test_invalid_port(self) -> None:
        cfg = _write_config({
            "honeypot": {
                "services": {"ssh": {"bind_port": 99999}},
            },
        })
        with pytest.raises(ConfigError, match="bind_port"):
            HoneypotConfig(cfg)

    def test_invalid_streaming_port(self) -> None:
        cfg = _write_config({
            "honeypot": {
                "streaming": {"port": 0},
            },
        })
        with pytest.raises(ConfigError, match="streaming.port"):
            HoneypotConfig(cfg)

    def test_invalid_dashboard_port(self) -> None:
        cfg = _write_config({
            "honeypot": {
                "dashboard": {"port": -1},
            },
        })
        with pytest.raises(ConfigError, match="dashboard.port"):
            HoneypotConfig(cfg)

    def test_invalid_formats_type(self) -> None:
        cfg = _write_config({
            "honeypot": {
                "reporting": {"formats": "not_a_list"},
            },
        })
        with pytest.raises(ConfigError, match="formats must be a list"):
            HoneypotConfig(cfg)

    # ── Properties (nested) ──

    def test_intel_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.intel_enabled is False
        assert c.mitre_mapping_enabled is False
        assert c.threat_scoring_enabled is False
        assert c.classification_enabled is True
        assert c.fingerprinting_enabled is True
        assert c.campaign_enabled is True

    def test_intel_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.intel_enabled is True
        assert c.mitre_mapping_enabled is True
        assert c.threat_scoring_enabled is True

    def test_ioc_geo_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.ioc_enabled is False
        assert c.geoip_enabled is False

    def test_ioc_geo_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.ioc_enabled is True
        assert c.geoip_enabled is True

    def test_session_recording(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.session_recording_enabled is False

    def test_streaming_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.streaming_enabled is True
        assert c.streaming_host == "0.0.0.0"
        assert c.streaming_port == 9999

    def test_streaming_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.streaming_enabled is False
        assert c.streaming_host == "127.0.0.1"
        assert c.streaming_port == 8765

    def test_dashboard_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.dashboard_enabled is False
        assert c.dashboard_port == 8501
        assert c.dashboard_refresh_interval == 5
        assert c.dashboard_theme == "light"
        assert c.world_map_enabled is False
        assert c.live_view_enabled is False
        assert c.soc_layout_enabled is False

    def test_dashboard_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.dashboard_enabled is True
        assert c.dashboard_port == 8501
        assert c.dashboard_refresh_interval == 3
        assert c.dashboard_theme == "dark"

    def test_content_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.content_fake_files is False
        assert c.content_canary_tokens is False
        assert c.content_fake_downloads is False
        assert c.content_upload_analysis is False

    def test_content_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.content_fake_files is True
        assert c.content_canary_tokens is True

    def test_reporting_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.reporting_enabled is False
        assert c.reporting_formats == ["json"]
        assert c.evidence_enabled is False
        assert c.export_stix is False
        assert c.export_openioc is False
        assert c.export_yara is False

    def test_reporting_formats_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.reporting_formats == ["json", "html", "csv"]

    def test_reporting_formats_not_list_raises(self) -> None:
        cfg = _write_config({
            "honeypot": {
                "reporting": {"formats": None},
            },
        })
        with pytest.raises(ConfigError, match="formats must be a list"):
            HoneypotConfig(cfg)

    def test_analytics_properties(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.analytics_enabled is False
        assert c.analytics_trends_days == 7
        assert c.search_index_enabled is False

    def test_analytics_properties_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.analytics_enabled is True
        assert c.analytics_trends_days == 30

    def test_data_dir(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.data_dir == Path("/data/honeypot")

    def test_data_dir_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert str(c.data_dir) == "data"

    def test_log_level(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.log_level == "DEBUG"

    def test_log_level_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert c.log_level == "INFO"

    def test_log_dir(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.log_dir == Path("/var/log")

    def test_ssh_enabled(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.ssh_enabled is True

    def test_ssh_port(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.ssh_port == 2222

    def test_http_enabled(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.http_enabled is True

    def test_http_port(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.http_port == 8080

    # ── Service config getters ──

    def test_get_ssh_config_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        cfg = c.get_ssh_config()
        assert cfg["enabled"] is True
        assert cfg["port"] == 2222
        assert cfg["host"] == "0.0.0.0"

    def test_get_ssh_config_custom(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        cfg = c.get_ssh_config()
        assert cfg["max_auth_tries"] == 10
        assert cfg["host_key"] == "/keys/server.key"

    def test_get_http_config_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        cfg = c.get_http_config()
        assert cfg["enabled"] is True
        assert cfg["port"] == 8080

    def test_get_http_config_custom(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        cfg = c.get_http_config()
        assert cfg["server_header"] == "Apache/2.4"
        assert cfg["fake_files"] is False

    def test_get_ftp_config(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        cfg = c.get_ftp_config()
        assert cfg["port"] == 21
        assert "ProFTPD" in cfg["banner"]

    def test_get_ftp_config_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        cfg = c.get_ftp_config()
        assert cfg["enabled"] is True
        assert cfg["port"] == 2121

    def test_get_telnet_config(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        cfg = c.get_telnet_config()
        assert cfg["enabled"] is True
        assert cfg["port"] == 2323

    def test_get_telnet_config_default(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        cfg = c.get_telnet_config()
        assert cfg["banner"] == "Ubuntu 22.04 LTS"

    # ── as_dict ──

    def test_as_dict(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        d = c.as_dict()
        assert d["honeypot"]["name"] == "TestHoneypot"

    # ── get method ──

    def test_get_nested(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.get("honeypot", "name") == "FullHoneypot"
        assert c.get("honeypot", "services", "ssh", "bind_port") == 2222

    def test_get_shorthand(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.get("name") == "FullHoneypot"
        assert c.get("services", "ssh", "bind_port") == 2222

    def test_get_default(self, full_config: Path) -> None:
        c = HoneypotConfig(full_config)
        assert c.get("nonexistent", default="fallback") == "fallback"

    def test_get_empty_keys(self, minimal_nested_config: Path) -> None:
        c = HoneypotConfig(minimal_nested_config)
        assert isinstance(c.get(), dict)
