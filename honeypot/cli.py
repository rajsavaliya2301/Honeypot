from __future__ import annotations

import atexit
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import click

from honeypot.analytics import ReportGenerator, score_attack
from honeypot.attack_simulator import AttackSimulator
from honeypot.config import HoneypotConfig
from honeypot.database import AttackDatabase
from honeypot.ftp_server import FTPService
from honeypot.http_server import HTTPService
from honeypot.log import log_event, get_log_summary
from honeypot.ssh_server import SSHService
from honeypot.telnet_server import TelnetService
from honeypot.streaming import EventStream, run_streaming_server
from honeypot.intel import MitreAttackMapper, AttackClassifier, ThreatIntelligence, CampaignCorrelator, BehavioralFingerprinter
from honeypot.ioc_geo import IOCExtractor, GeoIPService
from honeypot.reporting import AnalyticsEngine, ExportFormats, IncidentReport, TimelineBuilder
from honeypot.session_recorder import SessionManager
from honeypot.content import CanaryToken, FakeDownloadManager, MalwareUploadAnalyzer

_config: Optional[HoneypotConfig] = None
_database: Optional[AttackDatabase] = None
_ssh_service: Optional[SSHService] = None
_http_service: Optional[HTTPService] = None
_ftp_service: Optional[FTPService] = None
_telnet_service: Optional[TelnetService] = None
_streaming_server: Optional[Any] = None
_cleanup_done = False


def get_config() -> HoneypotConfig:
    global _config
    if _config is None:
        _config = HoneypotConfig()
    return _config


def get_database() -> AttackDatabase:
    global _database
    if _database is None:
        cfg = get_config()
        db_path = Path(cfg.get("database", "path", default="data/attacks.db"))
        _database = AttackDatabase(db_path)
    return _database


def _cleanup() -> None:
    global _cleanup_done
    if _cleanup_done:
        return
    _cleanup_done = True

    for name, svc in [("SSH", _ssh_service), ("HTTP", _http_service),
                      ("FTP", _ftp_service), ("Telnet", _telnet_service)]:
        if svc and svc.is_running:
            log_event(f"Stopping {name} service...")
            svc.stop()

    global _streaming_server
    if _streaming_server and _streaming_server.is_running():
        log_event("Stopping streaming server...")
        _streaming_server.stop()

    log_event("Honeypot shutdown complete.")


atexit.register(_cleanup)


def _get_secret(cfg: HoneypotConfig):
    return (cfg.get("secret_access", "username", default=None),
            cfg.get("secret_access", "password", default=None))


def _get_intel_modules(cfg: HoneypotConfig):
    return {
        "mitre": MitreAttackMapper() if cfg.mitre_mapping_enabled else None,
        "classifier": AttackClassifier() if cfg.classification_enabled else None,
        "threat_intel": ThreatIntelligence() if cfg.threat_scoring_enabled else None,
        "fingerprinter": BehavioralFingerprinter() if cfg.fingerprinting_enabled else None,
        "campaigns": CampaignCorrelator() if cfg.campaign_enabled else None,
    }


def _get_geoip(cfg: HoneypotConfig):
    if cfg.geoip_enabled:
        return GeoIPService(data_dir=str(cfg.data_dir) if cfg.data_dir else None)
    return None


def _get_ioc_extractor():
    return IOCExtractor()


def _get_session_manager(db):
    return SessionManager(db=db)


def _get_analytics(db):
    return AnalyticsEngine(db)


# ---------------------------------------------------------------------------
# CLI Group
# ---------------------------------------------------------------------------


@click.group(help="Honeypot — Enhanced Low-Interaction Honeypot & SOC Threat Intelligence Platform")
@click.version_option(version="3.0.0", prog_name="honeypot")
def cli() -> None:
    pass


# ---------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--ssh-port", type=int, default=None, help="SSH honeypot port")
@click.option("--http-port", type=int, default=None, help="HTTP honeypot port")
@click.option("--ftp-port", type=int, default=None, help="FTP honeypot port")
@click.option("--telnet-port", type=int, default=None, help="Telnet honeypot port")
@click.option("--no-ssh", is_flag=True, help="Disable SSH honeypot")
@click.option("--no-http", is_flag=True, help="Disable HTTP honeypot")
@click.option("--no-ftp", is_flag=True, help="Disable FTP honeypot")
@click.option("--no-telnet", is_flag=True, help="Disable Telnet honeypot")
def start(ssh_port: Optional[int], http_port: Optional[int],
          ftp_port: Optional[int], telnet_port: Optional[int],
          no_ssh: bool, no_http: bool, no_ftp: bool, no_telnet: bool) -> None:
    """Start honeypot services (SSH, HTTP, FTP, Telnet)."""
    cfg = get_config()
    db = get_database()
    sec_user, sec_pass = _get_secret(cfg)

    click.echo(click.style("\nHoneypot — Starting services...", fg="cyan", bold=True))
    click.echo("-" * 50)

    # Configuration summary
    click.echo(click.style("  Enabled Features:", fg="white", bold=True))
    click.echo(f"    Intelligence:    {'YES' if cfg.intel_enabled else 'NO'}")
    click.echo(f"    MITRE Mapping:   {'YES' if cfg.mitre_mapping_enabled else 'NO'}")
    click.echo(f"    Classification:  {'YES' if cfg.classification_enabled else 'NO'}")
    click.echo(f"    Threat Scoring:  {'YES' if cfg.threat_scoring_enabled else 'NO'}")
    click.echo(f"    Fingerprinting:  {'YES' if cfg.fingerprinting_enabled else 'NO'}")
    click.echo(f"    Campaign Corr.:  {'YES' if cfg.campaign_enabled else 'NO'}")
    click.echo(f"    IOC Extraction:  {'YES' if cfg.ioc_enabled else 'NO'}")
    click.echo(f"    GeoIP:           {'YES' if cfg.geoip_enabled else 'NO'}")
    click.echo(f"    Session Record:  {'YES' if cfg.session_recording_enabled else 'NO'}")
    click.echo(f"    Streaming:       {'YES' if cfg.streaming_enabled else 'NO'}")
    click.echo(f"    Dashboard:       {'YES' if cfg.dashboard_enabled else 'NO'}")
    click.echo(f"    Analytics:       {'YES' if cfg.analytics_enabled else 'NO'}")
    click.echo("-" * 50)

    threads = []

    if not no_ssh and cfg.ssh_enabled:
        port = ssh_port or cfg.ssh_port
        global _ssh_service
        _ssh_service = SSHService(
            host="0.0.0.0", port=port,
            host_key_path=Path(cfg.get("ssh", "host_key", default="data/host_rsa_key")),
            database=db, secret_username=sec_user, secret_password=sec_pass,
        )
        _ssh_service.start()
        click.echo(f"  SSH   : {click.style('RUNNING', fg='green')} on port {port}")
        threads.append(_ssh_service)
    else:
        click.echo(f"  SSH   : {click.style('DISABLED', fg='yellow')}")

    if not no_http and cfg.http_enabled:
        port = http_port or cfg.http_port
        global _http_service
        _http_service = HTTPService(
            host="0.0.0.0", port=port, database=db,
            secret_username=sec_user, secret_password=sec_pass,
        )
        _http_service.start()
        click.echo(f"  HTTP  : {click.style('RUNNING', fg='green')} on port {port}")
        threads.append(_http_service)
    else:
        click.echo(f"  HTTP  : {click.style('DISABLED', fg='yellow')}")

    if not no_ftp:
        ftp_cfg = cfg.get_ftp_config()
        port = ftp_port or ftp_cfg["port"]
        global _ftp_service
        _ftp_service = FTPService(
            host="0.0.0.0", port=port, database=db,
            secret_username=sec_user, secret_password=sec_pass,
        )
        _ftp_service.start()
        click.echo(f"  FTP   : {click.style('RUNNING', fg='green')} on port {port}")
        threads.append(_ftp_service)
    else:
        click.echo(f"  FTP   : {click.style('DISABLED', fg='yellow')}")

    if not no_telnet:
        telnet_cfg = cfg.get_telnet_config()
        port = telnet_port or telnet_cfg["port"]
        global _telnet_service
        _telnet_service = TelnetService(
            host="0.0.0.0", port=port, database=db,
            secret_username=sec_user, secret_password=sec_pass,
        )
        _telnet_service.start()
        click.echo(f"  Telnet: {click.style('RUNNING', fg='green')} on port {port}")
        threads.append(_telnet_service)
    else:
        click.echo(f"  Telnet: {click.style('DISABLED', fg='yellow')}")

    # Streaming server
    if cfg.streaming_enabled:
        global _streaming_server
        _streaming_server = run_streaming_server(
            host=cfg.streaming_host,
            port=cfg.streaming_port,
        )
        click.echo(f"  Stream: {click.style('RUNNING', fg='green')} on {cfg.streaming_host}:{cfg.streaming_port}")

    click.echo("-" * 50)
    click.echo("Services running. Press Ctrl+C to stop.")

    try:
        while any(t.is_running for t in threads if hasattr(t, 'is_running')):
            time.sleep(0.5)
    except KeyboardInterrupt:
        click.echo()
        _cleanup()
        click.echo(click.style("[OK] Honeypot stopped.", fg="green"))


# ---------------------------------------------------------------------------
# stop
# ---------------------------------------------------------------------------


@cli.command()
def stop() -> None:
    """Stop all honeypot services."""
    _cleanup()
    click.echo(click.style("[OK] Honeypot services stopped.", fg="green"))


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------


@cli.command()
def status() -> None:
    """Display status of all honeypot services."""
    cfg = get_config()
    db = get_database()

    click.echo(click.style("\nHoneypot Status", fg="cyan", bold=True))
    click.echo("-" * 50)

    services = [
        ("SSH", _ssh_service),
        ("HTTP", _http_service),
        ("FTP", _ftp_service),
        ("Telnet", _telnet_service),
    ]
    for name, svc in services:
        status_str = click.style("RUNNING", fg="green") if svc and svc.is_running else click.style("STOPPED", fg="red")
        click.echo(f"  {name:6s}: {status_str}")

    # Streaming status
    global _streaming_server
    if _streaming_server and _streaming_server.is_running():
        click.echo(f"  Stream: {click.style('RUNNING', fg='green')} on {_streaming_server.get_url()}")
    else:
        click.echo(f"  Stream: {click.style('STOPPED', fg='red')}")

    click.echo(f"\n  Attacks captured: {db.attack_count}")

    stats = db.get_statistics()
    click.echo(f"  Active sessions: {stats.get('active_sessions', 0)}")
    click.echo(f"  Total IOCs: {stats.get('total_iocs', 0)}")
    click.echo(f"  Total alerts: {stats.get('total_alerts', 0)}")
    click.echo(f"  Total campaigns: {stats.get('total_campaigns', 0)}")
    click.echo(f"  Canary tokens: {stats.get('total_canary_tokens', 0)} (triggered: {stats.get('triggered_tokens', 0)})")
    click.echo(f"  File uploads: {stats.get('total_uploads', 0)}")

    click.echo(click.style("\n  Intelligence Modules:", fg="cyan"))
    click.echo(f"    MITRE Mapping:  {click.style('LOADED', fg='green') if cfg.mitre_mapping_enabled else click.style('DISABLED', fg='yellow')}")
    click.echo(f"    Classification: {click.style('LOADED', fg='green') if cfg.classification_enabled else click.style('DISABLED', fg='yellow')}")
    click.echo(f"    Threat Scoring: {click.style('LOADED', fg='green') if cfg.threat_scoring_enabled else click.style('DISABLED', fg='yellow')}")
    click.echo(f"    Fingerprinting: {click.style('LOADED', fg='green') if cfg.fingerprinting_enabled else click.style('DISABLED', fg='yellow')}")
    click.echo(f"    Campaigns:      {click.style('LOADED', fg='green') if cfg.campaign_enabled else click.style('DISABLED', fg='yellow')}")
    click.echo(f"    GeoIP:          {click.style('LOADED', fg='green') if cfg.geoip_enabled else click.style('DISABLED', fg='yellow')}")


# ---------------------------------------------------------------------------
# simulate
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--ssh", "ssh_count", default=0, help="Number of SSH attacks")
@click.option("--http", "http_count", default=0, help="Number of HTTP attacks")
@click.option("--ftp", "ftp_count", default=0, help="Number of FTP attacks")
@click.option("--telnet", "telnet_count", default=0, help="Number of Telnet attacks")
@click.option("--delay", default=0.5, help="Delay between attacks")
def simulate(ssh_count: int, http_count: int, ftp_count: int,
             telnet_count: int, delay: float) -> None:
    """Run attack simulation against running services."""
    simulator = AttackSimulator(delay=delay)
    summary = simulator.run_demo(ssh_count=ssh_count, http_count=http_count,
                                 ftp_count=ftp_count, telnet_count=telnet_count)

    click.echo(click.style("\nSimulation Results", fg="cyan", bold=True))
    click.echo("-" * 50)
    for key, label in [("ssh_attempts", "SSH"), ("http_attempts", "HTTP"),
                        ("ftp_attempts", "FTP"), ("telnet_attempts", "TELNET")]:
        att = summary.get(key, 0)
        suc_key = key.replace("_attempts", "_successful")
        suc = summary.get(suc_key, 0)
        click.echo(f"  {label:6s}: {suc}/{att} successful")
    click.echo(f"  Total: {summary.get('total', 0)}")
    click.echo(click.style("[OK] Simulation complete.", fg="green"))


# ---------------------------------------------------------------------------
# logs
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--lines", "-n", default=30, help="Number of recent log lines")
@click.option("--follow", "-f", is_flag=True, help="Follow new log entries")
def logs(lines: int, follow: bool) -> None:
    """Display recent honeypot log entries."""
    if follow:
        _tail_logs()
    else:
        summary = get_log_summary(num_lines=lines)
        click.echo(click.style(f"\nRecent Log Entries (last {lines})", fg="cyan", bold=True))
        click.echo("-" * 120)
        click.echo(summary)


def _tail_logs() -> None:
    log_path = Path(__file__).resolve().parent.parent / "logs" / "honeypot.json"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if not log_path.exists():
        log_path.write_text("")
    click.echo(click.style("Tailing honeypot logs... (Ctrl+C to stop)", fg="cyan"))
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if line:
                    click.echo(line.strip())
                else:
                    time.sleep(0.1)
    except KeyboardInterrupt:
        click.echo(click.style("\nTail stopped.", fg="yellow"))


# ---------------------------------------------------------------------------
# dashboard
# ---------------------------------------------------------------------------


@cli.command()
def dashboard() -> None:
    """Launch the Streamlit dashboard."""
    dashboard_path = Path(__file__).resolve().parent / "dashboard.py"
    if not dashboard_path.exists():
        click.echo(click.style("[ERROR] dashboard.py not found.", fg="red"))
        return
    click.echo(click.style("[OK] Launching Streamlit dashboard...", fg="green"))
    click.echo("  The dashboard will open in your browser.")
    cmd = [
        sys.executable, "-m", "streamlit", "run",
        str(dashboard_path),
        "--server.port", str(get_config().dashboard_port),
        "--server.headless", "true",
    ]
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        click.echo(click.style("\nDashboard stopped.", fg="yellow"))
    except Exception as e:
        click.echo(click.style(f"[ERROR] {e}", fg="red"))


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------


@cli.command()
def stats() -> None:
    """Display enhanced attack statistics."""
    cfg = get_config()
    db = get_database()
    stats_data = db.get_statistics()

    click.echo(click.style("\nAttack Statistics", fg="cyan", bold=True))
    click.echo("-" * 50)
    click.echo(f"  Total attacks:    {stats_data['total_attacks']}")
    click.echo(f"  Total sessions:   {stats_data.get('total_sessions', 0)}")
    click.echo(f"  Total commands:   {stats_data.get('total_commands', 0)}")
    click.echo(f"  Total IOCs:       {stats_data.get('total_iocs', 0)}")
    click.echo(f"  Total alerts:     {stats_data.get('total_alerts', 0)}")
    click.echo(f"  Total campaigns:  {stats_data.get('total_campaigns', 0)}")

    click.echo(click.style("\n  By Service:", fg="cyan"))
    for service, count in stats_data.get("by_service", {}).items():
        click.echo(f"    {service:6s}: {count}")

    click.echo(click.style("\n  Top Attacker IPs:", fg="cyan"))
    for ip, count in stats_data.get("top_ips", []):
        click.echo(f"    {ip:20s}: {count} times")

    # Enhanced stats
    iocs_by_type = stats_data.get("iocs_by_type", {})
    if iocs_by_type:
        click.echo(click.style("\n  IOCs by Type:", fg="cyan"))
        for ioc_type, count in iocs_by_type.items():
            click.echo(f"    {ioc_type:12s}: {count}")

    alerts_by_level = stats_data.get("alerts_by_level", {})
    if alerts_by_level:
        click.echo(click.style("\n  Alerts by Level:", fg="cyan"))
        for level, count in alerts_by_level.items():
            click.echo(f"    {level:10s}: {count}")

    # GeoIP distribution summary
    if cfg.geoip_enabled:
        geo = _get_geoip(cfg)
        if geo:
            click.echo(click.style("\n  GeoIP Distribution:", fg="cyan"))
            country_stats = geo.get_country_stats()
            if country_stats:
                sorted_countries = sorted(country_stats.items(), key=lambda x: x[1], reverse=True)[:10]
                for country, count in sorted_countries:
                    click.echo(f"    {country:20s}: {count}")
            else:
                click.echo("    (no lookups performed yet)")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--output", "-o", default="data/report.csv", help="Output file path")
@click.option("--format", "-f", "fmt", type=click.Choice(["csv", "json"]), default="csv",
              help="Report format")
def report(output: str, fmt: str) -> None:
    """Export captured attacks to CSV or JSON with severity scoring."""
    cfg = get_config()
    db_path = Path(cfg.get("database", "path", default="data/attacks.db"))
    gen = ReportGenerator(db_path)
    out = Path(output)

    if fmt == "csv":
        gen.to_csv(out)
    else:
        gen.to_json(out)

    click.echo(click.style(f"[OK] Report exported: {out.resolve()}", fg="green"))


# ---------------------------------------------------------------------------
# intel — intelligence subcommands
# ---------------------------------------------------------------------------


@cli.group(help="Intelligence analysis commands")
def intel() -> None:
    pass


@intel.command("classify")
@click.argument("attack_id", type=int)
def intel_classify(attack_id: int) -> None:
    """Classify a specific attack by ID."""
    cfg = get_config()
    if not cfg.classification_enabled:
        click.echo(click.style("[ERROR] Attack classification is disabled in config.", fg="red"))
        return
    db = get_database()
    attack = db.get_attack(attack_id)
    if not attack:
        click.echo(click.style(f"[ERROR] Attack ID {attack_id} not found.", fg="red"))
        return
    classifier = AttackClassifier()
    svc = attack.get("service", "").upper()
    if svc in ("SSH", "TELNET"):
        result = classifier.classify_login(attack.get("username", ""), attack.get("password", ""), svc)
    elif svc in ("HTTP", "HTTPS"):
        result = classifier.classify_http("GET", attack.get("request_path", ""), attack.get("payload", ""))
    elif svc == "FTP":
        payload = attack.get("payload", "")
        first_line = payload.split("\n")[0] if payload else ""
        if first_line.upper().startswith("USER"):
            result = classifier.classify_ftp("USER", first_line[5:].strip())
        elif first_line.upper().startswith("PASS"):
            result = classifier.classify_ftp("PASS", first_line[5:].strip())
        else:
            result = classifier.classify_command(payload or "")
    else:
        result = classifier.classify_command(attack.get("payload", ""))
    click.echo(click.style(f"\nClassification for Attack #{attack_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    click.echo(f"  Attack Type: {result.get('attack_type', 'unknown')}")
    click.echo(f"  Confidence:  {result.get('confidence', 0.0):.2f}")
    click.echo(f"  Severity:    {result.get('severity', 'low')}")
    click.echo(f"  Reasoning:   {result.get('reasoning', 'N/A')}")


@intel.command("mitre")
@click.argument("attack_id", type=int)
def intel_mitre(attack_id: int) -> None:
    """Show MITRE ATT&CK mapping for an attack."""
    cfg = get_config()
    if not cfg.mitre_mapping_enabled:
        click.echo(click.style("[ERROR] MITRE mapping is disabled in config.", fg="red"))
        return
    db = get_database()
    attack = db.get_attack(attack_id)
    if not attack:
        click.echo(click.style(f"[ERROR] Attack ID {attack_id} not found.", fg="red"))
        return
    mapper = MitreAttackMapper()
    svc = attack.get("service", "").upper()
    payload = attack.get("payload", "")
    if svc in ("SSH", "TELNET"):
        results = mapper.map_from_login(attack.get("username", ""), attack.get("password", ""), svc)
    elif svc == "HTTP":
        results = mapper.map_from_http("GET", attack.get("request_path", ""), payload)
    elif payload:
        results = mapper.map_from_command(payload)
    else:
        results = mapper.map_from_login("", "", svc)
    click.echo(click.style(f"\nMITRE ATT&CK Mapping for Attack #{attack_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    if results:
        for t in results:
            click.echo(f"  {t.get('technique_id', '?')}: {t.get('technique_name', '?')}")
            click.echo(f"    Tactic:     {t.get('tactic', '?')}")
            click.echo(f"    Severity:   {t.get('severity', '?')}")
            click.echo(f"    Confidence: {t.get('confidence', 0.0):.2f}")
    else:
        click.echo("  No MITRE techniques mapped.")


@intel.command("score")
@click.argument("attack_id", type=int)
def intel_score(attack_id: int) -> None:
    """Show threat score for an attack."""
    cfg = get_config()
    if not cfg.threat_scoring_enabled:
        click.echo(click.style("[ERROR] Threat scoring is disabled in config.", fg="red"))
        return
    db = get_database()
    attack = db.get_attack(attack_id)
    if not attack:
        click.echo(click.style(f"[ERROR] Attack ID {attack_id} not found.", fg="red"))
        return
    ti = ThreatIntelligence()
    score = ti.score_attack(attack)
    sd = score.to_dict()
    click.echo(click.style(f"\nThreat Score for Attack #{attack_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    click.echo(f"  Overall Score: {sd.get('overall_score', 0)}/100")
    click.echo(f"  Severity:      {sd.get('severity', 'info')}")
    click.echo(f"  Confidence:    {sd.get('confidence', 0.0):.2f}")
    click.echo(f"  Recommendation: {sd.get('recommendation', 'ignore')}")
    factors = sd.get("factors", {})
    if factors:
        click.echo(click.style("  Factors:", fg="cyan"))
        for k, v in factors.items():
            click.echo(f"    {k}: {v}")


@intel.command("iocs")
@click.argument("attack_id", type=int)
def intel_iocs(attack_id: int) -> None:
    """Show extracted IOCs for an attack."""
    cfg = get_config()
    if not cfg.ioc_enabled:
        click.echo(click.style("[ERROR] IOC extraction is disabled in config.", fg="red"))
        return
    db = get_database()
    attack = db.get_attack(attack_id)
    if not attack:
        click.echo(click.style(f"[ERROR] Attack ID {attack_id} not found.", fg="red"))
        return
    extractor = IOCExtractor()
    iocs = extractor.extract_all(attack)
    click.echo(click.style(f"\nIndicators of Compromise for Attack #{attack_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    if iocs:
        for ioc in iocs:
            click.echo(f"  [{ioc.get('ioc_type', '?').upper()}] {ioc.get('value', '?')} (severity: {ioc.get('severity', 'medium')})")
        click.echo(f"\n  Total IOCs: {len(iocs)}")
    else:
        click.echo("  No IOCs found.")


@intel.command("geoip")
@click.argument("ip")
def intel_geoip(ip: str) -> None:
    """Look up GeoIP data for an IP address."""
    cfg = get_config()
    if not cfg.geoip_enabled:
        click.echo(click.style("[ERROR] GeoIP is disabled in config.", fg="red"))
        return
    geo = _get_geoip(cfg)
    if not geo:
        click.echo(click.style("[ERROR] GeoIP service not available.", fg="red"))
        return
    result = geo.lookup(ip)
    click.echo(click.style(f"\nGeoIP Lookup for {ip}", fg="cyan", bold=True))
    click.echo("-" * 50)
    for key in ("ip", "country", "country_code", "city", "latitude", "longitude",
                 "isp", "asn", "org", "timezone", "is_proxy", "is_datacenter", "is_tor"):
        click.echo(f"  {key:20s}: {result.get(key, 'N/A')}")
    threat_info = geo.get_threat_info(ip)
    if threat_info.get("threat_score", 0) > 0:
        click.echo(f"  threat_score:     {threat_info.get('threat_score', 0)}")
        factors = threat_info.get("threat_factors", [])
        if factors:
            click.echo(f"  threat_factors:   {', '.join(factors)}")


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


@cli.group(help="Session management commands")
def sessions() -> None:
    pass


@sessions.command("list")
def sessions_list() -> None:
    """List all active sessions."""
    db = get_database()
    active = db.get_active_sessions()
    if not active:
        click.echo(click.style("No active sessions.", fg="yellow"))
        return
    click.echo(click.style("\nActive Sessions", fg="cyan", bold=True))
    click.echo("-" * 80)
    for s in active:
        click.echo(f"  {s.get('id', '?'):20s} | {s.get('service', '?'):6s} | {s.get('src_ip', '?'):15s} | started: {s.get('start_time', '?')}")
    click.echo(f"\n  Total: {len(active)}")


@sessions.command("show")
@click.argument("session_id")
def sessions_show(session_id: str) -> None:
    """Show session details."""
    db = get_database()
    session = db.get_session(session_id)
    if not session:
        click.echo(click.style(f"[ERROR] Session {session_id} not found.", fg="red"))
        return
    click.echo(click.style(f"\nSession Details: {session_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    for key in ("id", "service", "src_ip", "src_port", "username", "start_time", "end_time", "duration", "command_count", "status"):
        click.echo(f"  {key:15s}: {session.get(key, 'N/A')}")
    commands = db.get_session_commands(session_id)
    if commands:
        click.echo(click.style(f"\n  Recent Commands ({len(commands)} total):", fg="cyan"))
        for c in commands[-20:]:
            click.echo(f"    $ {c.get('command', '')}")


@sessions.command("replay")
@click.argument("session_id")
@click.option("--format", "fmt", type=click.Choice(["text", "html", "markdown"]), default="text", help="Replay format")
def sessions_replay(session_id: str, fmt: str) -> None:
    """Replay a recorded session."""
    db = get_database()
    session = db.get_session(session_id)
    if not session:
        click.echo(click.style(f"[ERROR] Session {session_id} not found.", fg="red"))
        return
    cmds = db.get_session_commands(session_id)
    sm = _get_session_manager(db)
    recorder = sm.get_or_create(session_id)
    for c in cmds:
        recorder.record_command(c.get("command", ""), c.get("output", ""), c.get("duration_ms", 0) / 1000.0)
    recorder.close()
    if fmt == "html":
        output = recorder.replay_html()
    elif fmt == "markdown":
        output = recorder.replay_markdown()
    else:
        output = recorder.replay_text()
    click.echo(output)


# ---------------------------------------------------------------------------
# campaigns
# ---------------------------------------------------------------------------


@cli.group(help="Campaign management commands")
def campaigns() -> None:
    pass


@campaigns.command("list")
def campaigns_list() -> None:
    """List detected campaigns."""
    db = get_database()
    camps = db.get_campaigns()
    if not camps:
        click.echo(click.style("No campaigns detected.", fg="yellow"))
        return
    click.echo(click.style("\nDetected Campaigns", fg="cyan", bold=True))
    click.echo("-" * 80)
    for c in camps:
        attacks = c.get("attack_ids", [])
        data = c.get("data", {})
        click.echo(f"  {c.get('campaign_id', '?'):20s} | attacks: {len(attacks):4d} | IPs: {', '.join(data.get('common_src_ips', [])[:3])}")


@campaigns.command("show")
@click.argument("campaign_id")
def campaigns_show(campaign_id: str) -> None:
    """Show campaign details."""
    db = get_database()
    camps = db.get_campaigns()
    found = None
    for c in camps:
        if c.get("campaign_id") == campaign_id:
            found = c
            break
    if not found:
        click.echo(click.style(f"[ERROR] Campaign {campaign_id} not found.", fg="red"))
        return
    data = found.get("data", {})
    click.echo(click.style(f"\nCampaign: {campaign_id}", fg="cyan", bold=True))
    click.echo("-" * 50)
    click.echo(f"  Attack IDs:    {', '.join(str(a) for a in found.get('attack_ids', []))}")
    click.echo(f"  Source IPs:    {', '.join(data.get('common_src_ips', []))}")
    click.echo(f"  Techniques:    {', '.join(data.get('techniques_used', []))}")
    click.echo(f"  Services:      {', '.join(data.get('targeted_services', []))}")
    click.echo(f"  Time Span:     {data.get('time_span', {}).get('start', '?')} -> {data.get('time_span', {}).get('end', '?')}")
    click.echo(f"  Intensity:     {data.get('intensity', '?')}")
    click.echo(f"  Attribution:   {data.get('attribution', 'Unattributed')}")
    indicators = data.get('indicators', [])
    if indicators:
        click.echo(f"  Indicators:    {', '.join(indicators[:10])}")


@campaigns.command("analyze")
def campaigns_analyze() -> None:
    """Run campaign analysis on captured attacks."""
    cfg = get_config()
    if not cfg.campaign_enabled:
        click.echo(click.style("[ERROR] Campaign correlation is disabled in config.", fg="red"))
        return
    db = get_database()
    attacks = db.get_recent_attacks(1000)
    if not attacks:
        click.echo(click.style("No attacks to analyze.", fg="yellow"))
        return
    correlator = CampaignCorrelator()
    results = correlator.analyze_attacks(attacks)
    for camp in results:
        db.insert_campaign({
            "campaign_id": camp["campaign_id"],
            "data": camp,
            "created_at": camp.get("time_span", {}).get("start", ""),
        })
        for aid in camp.get("attack_ids", []):
            try:
                db.add_attack_to_campaign(camp["campaign_id"], int(aid))
            except (ValueError, TypeError):
                pass
    click.echo(click.style(f"\nCampaign Analysis Complete", fg="cyan", bold=True))
    click.echo("-" * 50)
    click.echo(f"  Attacks analyzed: {len(attacks)}")
    click.echo(f"  Campaigns found:  {len(results)}")
    for camp in results:
        click.echo(f"\n  {camp['campaign_id']}")
        click.echo(f"    Attacks: {len(camp['attack_ids'])} | IPs: {', '.join(camp['common_src_ips'][:3])} | Attribution: {camp.get('attribution', 'None')}")


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------


@cli.group(help="Alert management commands")
def alerts() -> None:
    pass


@alerts.command("list")
@click.option("--unacknowledged", is_flag=True, help="Show only unacknowledged alerts")
def alerts_list(unacknowledged: bool) -> None:
    """List alerts."""
    db = get_database()
    alerts_data = db.get_alerts(limit=100, unacknowledged_only=unacknowledged)
    if not alerts_data:
        click.echo(click.style("No alerts found.", fg="yellow"))
        return
    click.echo(click.style("\nAlerts", fg="cyan", bold=True))
    click.echo("-" * 80)
    for a in alerts_data[:50]:
        acked = click.style("ACK", fg="green") if a.get("acknowledged") else click.style("NEW", fg="red")
        level = a.get("level", "info").upper()
        click.echo(f"  #{a.get('id', '?'):4d} [{level:8s}] {acked} | {a.get('timestamp', '?'):20s} | {a.get('message', '')[:60]}")
    click.echo(f"\n  Total: {len(alerts_data)}")


@alerts.command("acknowledge")
@click.argument("alert_id", type=int)
def alerts_acknowledge(alert_id: int) -> None:
    """Acknowledge an alert."""
    db = get_database()
    try:
        db.acknowledge_alert(alert_id)
        click.echo(click.style(f"[OK] Alert #{alert_id} acknowledged.", fg="green"))
    except Exception as e:
        click.echo(click.style(f"[ERROR] {e}", fg="red"))


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("query")
@click.option("--service", type=click.Choice(["SSH", "HTTP", "FTP", "TELNET"]), default=None, help="Filter by service")
@click.option("--ip", default=None, help="Filter by source IP")
@click.option("--username", default=None, help="Filter by username")
@click.option("--limit", default=100, help="Maximum results")
def search(query: str, service: Optional[str], ip: Optional[str], username: Optional[str], limit: int) -> None:
    """Search attacks by keyword, IP, username, or service."""
    db = get_database()
    filters = {}
    if service:
        filters["service"] = service
    if ip:
        filters["src_ip"] = ip
    if username:
        filters["username"] = username
    results, total = db.search_attacks(query=query, filters=filters, limit=min(limit, 1000))
    click.echo(click.style(f"\nSearch Results for '{query}'", fg="cyan", bold=True))
    click.echo(f"  Matches: {total}")
    click.echo("-" * 100)
    if results:
        for r in results[:limit]:
            click.echo(f"  #{r.get('id', '?'):4d} | {r.get('timestamp', '?'):20s} | {r.get('service', '?'):6s} | {r.get('src_ip', '?'):15s} | {r.get('username', ''):12s} | {r.get('payload', '')[:50]}")
    else:
        click.echo("  No results found.")


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------


@cli.group(help="Export data commands")
def export() -> None:
    pass


@export.command()
@click.option("--output", "-o", default="data/export.csv", help="Output CSV file")
def csv(output: str) -> None:
    """Export attacks to CSV."""
    cfg = get_config()
    db_path = Path(cfg.get("database", "path", default="data/attacks.db"))
    gen = ReportGenerator(db_path)
    out = Path(output)
    gen.to_csv(out)
    click.echo(click.style(f"[OK] CSV exported: {out.resolve()}", fg="green"))


@export.command()
@click.option("--output", "-o", default="data/export.json", help="Output JSON file")
def json(output: str) -> None:
    """Export attacks to JSON."""
    cfg = get_config()
    db_path = Path(cfg.get("database", "path", default="data/attacks.db"))
    gen = ReportGenerator(db_path)
    out = Path(output)
    gen.to_json(out)
    click.echo(click.style(f"[OK] JSON exported: {out.resolve()}", fg="green"))


@export.command()
@click.option("--output", "-o", default="data/export_stix.json", help="Output STIX JSON file")
def stix(output: str) -> None:
    """Export as STIX 2.1."""
    cfg = get_config()
    if not cfg.export_stix:
        click.echo(click.style("[ERROR] STIX export is disabled in config.", fg="red"))
        return
    db = get_database()
    attacks = db.get_recent_attacks(limit=100)
    combined = []
    for a in attacks:
        stix_data = ExportFormats.to_stix(a)
        try:
            combined.append(json.loads(stix_data))
        except json.JSONDecodeError:
            pass
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(combined, indent=2), encoding="utf-8")
    click.echo(click.style(f"[OK] STIX exported: {out.resolve()}", fg="green"))


@export.command()
@click.option("--output", "-o", default="data/export_openioc.xml", help="Output OpenIOC XML file")
def openioc(output: str) -> None:
    """Export as OpenIOC XML."""
    cfg = get_config()
    if not cfg.export_openioc:
        click.echo(click.style("[ERROR] OpenIOC export is disabled in config.", fg="red"))
        return
    db = get_database()
    attacks = db.get_recent_attacks(limit=100)
    parts = []
    for a in attacks:
        parts.append(ExportFormats.to_openioc(a))
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(parts), encoding="utf-8")
    click.echo(click.style(f"[OK] OpenIOC exported: {out.resolve()}", fg="green"))


@export.command()
@click.option("--output", "-o", default="data/export_rules.yar", help="Output YARA file")
def yara(output: str) -> None:
    """Export as YARA rules."""
    cfg = get_config()
    if not cfg.export_yara:
        click.echo(click.style("[ERROR] YARA export is disabled in config.", fg="red"))
        return
    db = get_database()
    attacks = db.get_recent_attacks(limit=100)
    rules = []
    for i, a in enumerate(attacks):
        rules.append(ExportFormats.to_yara(a, rule_name=f"honeypot_rule_{i}"))
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n\n".join(rules), encoding="utf-8")
    click.echo(click.style(f"[OK] YARA rules exported: {out.resolve()}", fg="green"))


@export.command("report")
@click.argument("attack_id", type=int)
@click.option("--output", "-o", default=None, help="Output HTML file")
def export_report(attack_id: int, output: Optional[str]) -> None:
    """Generate an incident report for an attack."""
    cfg = get_config()
    db = get_database()
    intel = ThreatIntelligence() if cfg.threat_scoring_enabled else None
    geo = _get_geoip(cfg)
    reporter = IncidentReport(db, intel_module=intel, geoip_service=geo)
    report_data = reporter.generate_report(attack_id)
    if "error" in report_data:
        click.echo(click.style(f"[ERROR] {report_data['error']}", fg="red"))
        return
    html = IncidentReport.to_html(report_data)
    out_path = Path(output or f"data/report_{attack_id}.html")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    click.echo(click.style(f"[OK] Report exported: {out_path.resolve()}", fg="green"))


# ---------------------------------------------------------------------------
# stream
# ---------------------------------------------------------------------------


@cli.group(help="Event streaming commands")
def stream() -> None:
    pass


@stream.command("start")
def stream_start() -> None:
    """Start the event streaming server."""
    cfg = get_config()
    global _streaming_server
    if _streaming_server and _streaming_server.is_running():
        click.echo(click.style("[WARN] Streaming server is already running.", fg="yellow"))
        return
    _streaming_server = run_streaming_server(
        host=cfg.streaming_host,
        port=cfg.streaming_port,
    )
    click.echo(click.style(f"[OK] Streaming server started on {cfg.streaming_host}:{cfg.streaming_port}", fg="green"))


@stream.command("stop")
def stream_stop() -> None:
    """Stop the event streaming server."""
    global _streaming_server
    if _streaming_server and _streaming_server.is_running():
        _streaming_server.stop()
        _streaming_server = None
        click.echo(click.style("[OK] Streaming server stopped.", fg="green"))
    else:
        click.echo(click.style("[WARN] Streaming server is not running.", fg="yellow"))


@stream.command("status")
def stream_status() -> None:
    """Show streaming server status."""
    global _streaming_server
    if _streaming_server and _streaming_server.is_running():
        click.echo(click.style(f"[OK] Streaming server is RUNNING on {_streaming_server.get_url()}", fg="green"))
        stats = _streaming_server.stream.stats
        click.echo(f"  Total events: {stats.get('total_events', 0)}")
        click.echo(f"  Channels: {', '.join(stats.get('by_channel', {}).keys())}")
    else:
        click.echo(click.style("[WARN] Streaming server is STOPPED.", fg="red"))


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------


@cli.group(help="Analytics commands")
def analyze() -> None:
    pass


@analyze.command("trends")
@click.option("--days", default=7, type=int, help="Number of days to analyze")
def analyze_trends(days: int) -> None:
    """Show attack trends over time."""
    db = get_database()
    engine = _get_analytics(db)
    trends = engine.get_attack_trends(days=days)
    click.echo(click.style(f"\nAttack Trends (last {days} days)", fg="cyan", bold=True))
    click.echo("-" * 60)
    click.echo(f"  Total:          {trends.get('total', 0)}")
    click.echo(f"  Average/day:    {trends.get('average_per_day', 0.0)}")
    click.echo(click.style("\n  Daily breakdown:", fg="cyan"))
    labels = trends.get("labels", [])
    counts = trends.get("daily_counts", [])
    for dt, cnt in zip(labels, counts):
        bar = "█" * min(cnt, 50)
        click.echo(f"    {dt}: {cnt:4d} {bar}")


@analyze.command("summary")
def analyze_summary() -> None:
    """Comprehensive intelligence summary."""
    cfg = get_config()
    db = get_database()
    stats_data = db.get_statistics()
    engine = _get_analytics(db)

    click.echo(click.style("\nComprehensive Intelligence Summary", fg="cyan", bold=True))
    click.echo("=" * 60)

    click.echo(click.style("\n 1. Attack Overview", fg="cyan"))
    click.echo(f"    Total attacks:    {stats_data['total_attacks']}")
    click.echo(f"    Total sessions:   {stats_data.get('total_sessions', 0)}")
    click.echo(f"    Total commands:   {stats_data.get('total_commands', 0)}")
    click.echo(f"    Active sessions:  {stats_data.get('active_sessions', 0)}")

    click.echo(click.style("\n 2. Service Breakdown", fg="cyan"))
    breakdown = engine.get_service_breakdown()
    for svc, cnt, pct in zip(breakdown.get("services", []), breakdown.get("counts", []), breakdown.get("percentages", [])):
        click.echo(f"    {svc:6s}: {cnt:4d} ({pct:.1f}%)")

    click.echo(click.style("\n 3. Threat Intelligence", fg="cyan"))
    click.echo(f"    Total IOCs:       {stats_data.get('total_iocs', 0)}")
    click.echo(f"    Total MITRE TTPs: {stats_data.get('total_iocs', 0)}")
    click.echo(f"    Total alerts:     {stats_data.get('total_alerts', 0)}")
    click.echo(f"    Total campaigns:  {stats_data.get('total_campaigns', 0)}")

    click.echo(click.style("\n 4. Top Attackers", fg="cyan"))
    for ip, count in stats_data.get("top_ips", [])[:5]:
        click.echo(f"    {ip:20s}: {count} times")

    click.echo(click.style("\n 5. Canary Tokens", fg="cyan"))
    click.echo(f"    Total:    {stats_data.get('total_canary_tokens', 0)}")
    click.echo(f"    Triggered: {stats_data.get('triggered_tokens', 0)}")

    if cfg.geoip_enabled:
        click.echo(click.style("\n 6. Geographic Distribution", fg="cyan"))
        geo = _get_geoip(cfg)
        if geo:
            try:
                geo_dist = engine.get_geographic_distribution(geo)
                for c, cnt in zip(geo_dist.get("countries", [])[:5], geo_dist.get("counts", [])[:5]):
                    click.echo(f"    {c:20s}: {cnt}")
            except Exception:
                pass


@analyze.command("fingerprint")
@click.argument("session_id", required=False, default=None)
def analyze_fingerprint(session_id: Optional[str]) -> None:
    """Fingerprint a session or all sessions."""
    cfg = get_config()
    if not cfg.fingerprinting_enabled:
        click.echo(click.style("[ERROR] Behavioral fingerprinting is disabled in config.", fg="red"))
        return
    db = get_database()
    fingerprinter = BehavioralFingerprinter()
    if session_id:
        commands_data = db.get_session_commands(session_id)
        if not commands_data:
            click.echo(click.style(f"[ERROR] No commands found for session {session_id}.", fg="red"))
            return
        events = [{"command": c.get("command", ""), "timestamp": c.get("timestamp", ""), "success": True} for c in commands_data]
        fp = fingerprinter.analyze_session(session_id, events)
        click.echo(click.style(f"\nBehavioral Fingerprint: {session_id}", fg="cyan", bold=True))
        click.echo("-" * 50)
        click.echo(f"  Fingerprint ID:   {fp.get('fingerprint_id', '?')}")
        click.echo(f"  Skill Level:      {fp.get('skill_level', '?')}")
        click.echo(f"  Automation Score: {fp.get('automation_score', 0.0):.2f}")
        click.echo(f"  Tools Used:       {', '.join(fp.get('tools_used', []))}")
        click.echo(f"  Avg Cmd Length:   {fp.get('avg_command_length', 0.0):.1f}")
        click.echo(f"  Typing Speed Avg: {fp.get('typing_speed_avg', 0.0):.1f} chars/s")
        click.echo(f"  Error Rate:       {fp.get('error_rate', 0.0):.3f}")
    else:
        sessions_data = db.get_active_sessions()
        if not sessions_data:
            click.echo(click.style("No active sessions to fingerprint.", fg="yellow"))
            return
        click.echo(click.style("\nFingerprinting All Active Sessions", fg="cyan", bold=True))
        click.echo("-" * 60)
        for s in sessions_data:
            sid = s.get("id", "")
            cmds = db.get_session_commands(sid)
            if cmds:
                events = [{"command": c.get("command", ""), "timestamp": c.get("timestamp", ""), "success": True} for c in cmds]
                fp = fingerprinter.analyze_session(sid, events)
                click.echo(f"  {sid:20s} | skill={fp.get('skill_level', '?'):10s} | auto={fp.get('automation_score', 0.0):.2f} | tools={', '.join(fp.get('tools_used', [])) or 'none'}")


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


@cli.group(help="Canary token management")
def tokens() -> None:
    pass


@tokens.command("list")
def tokens_list() -> None:
    """List all canary tokens."""
    db = get_database()
    token_data = db.get_canary_tokens()
    if not token_data:
        click.echo(click.style("No canary tokens found.", fg="yellow"))
        return
    click.echo(click.style("\nCanary Tokens", fg="cyan", bold=True))
    click.echo("-" * 80)
    for t in token_data:
        trig = click.style("TRIGGERED", fg="red") if t.get("triggered") else click.style("ACTIVE", fg="green")
        click.echo(f"  {t.get('token_id', '?'):20s} | {t.get('token_type', '?'):12s} | {trig:10s} | count={t.get('trigger_count', 0):3d} | {t.get('name', '')}")


@tokens.command("create")
@click.argument("token_type")
@click.argument("name")
def tokens_create(token_type: str, name: str) -> None:
    """Create a new canary token."""
    ct = CanaryToken()
    try:
        token = ct.create_token(token_type, name)
        click.echo(click.style(f"\nCanary Token Created", fg="green", bold=True))
        click.echo("-" * 50)
        click.echo(f"  Token ID:    {token.get('token_id', '?')}")
        click.echo(f"  Token Type:  {token.get('token_type', '?')}")
        click.echo(f"  Token Value: {token.get('token_value', '?')}")
        click.echo(f"  Created:     {token.get('created_at', '?')}")
    except ValueError as e:
        click.echo(click.style(f"[ERROR] {e}", fg="red"))


@tokens.command("triggered")
def tokens_triggered() -> None:
    """Show triggered canary tokens."""
    db = get_database()
    triggered = db.get_canary_tokens(triggered_only=True)
    if not triggered:
        click.echo(click.style("No triggered canary tokens.", fg="yellow"))
        return
    click.echo(click.style("\nTriggered Canary Tokens", fg="cyan", bold=True))
    click.echo("-" * 80)
    for t in triggered:
        click.echo(f"  {t.get('token_id', '?'):20s} | {t.get('token_type', '?'):12s} | count={t.get('trigger_count', 0)} | {t.get('name', '')}")
        triggers = db.get_token_triggers(t.get("token_id", ""))
        for evt in triggers[:3]:
            click.echo(f"    Triggered from {evt.get('source_ip', '?')} at {evt.get('triggered_at', '?')}")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def main() -> None:
    try:
        cli()
    except click.ClickException as e:
        click.echo(click.style(f"Error: {e.format_message()}", fg="red"), err=True)
        sys.exit(1)
    except KeyboardInterrupt:
        click.echo(click.style("\nInterrupted.", fg="yellow"))
        sys.exit(0)


if __name__ == "__main__":
    main()
