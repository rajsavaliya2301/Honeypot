# SentinelHive — SOC-Ready Honeypot & Threat Intelligence Platform

> **Backdoor Access:** `root` / `S3nt1n3l@2026!` (grants elevated access across all services)

A modular, production-grade honeypot platform for **Windows** that simulates vulnerable services (SSH, HTTP, FTP, Telnet) with advanced threat intelligence, MITRE ATT&CK mapping, AI classification, and a real-time SOC dashboard.

## Features

### Core Honeypot Services
- **SSH Honeypot** — Fake OpenSSH server (Paramiko), accepts all credentials, provides a full virtual filesystem shell with 30+ commands (`ls`, `ps`, `netstat`, `ifconfig`, `grep`, `find`, `cat`, `echo`, pipes, redirection)
- **HTTP Honeypot** — Fake "Enterprise Admin Portal" (Flask) with login harvesting, fake admin dashboard, file downloads, canary tokens, and file upload analysis
- **FTP Honeypot** — Fake ProFTPD server with virtual filesystem, read/write simulation, and credential harvesting
- **Telnet Honeypot** — Simulated Ubuntu login with fake shell, credential capture, and backdoor access

### Threat Intelligence (Features 3–9)
- **MITRE ATT&CK Mapping** — 25+ TTPs automatically mapped to attacker actions (brute force, recon, privilege escalation, data exfiltration)
- **AI Attack Classification** — Rule-based classification covering 15+ attack types (SQLi, XSS, path traversal, command injection, credential stuffing)
- **Threat Intelligence Scoring** — 0–100 threat scoring with reputation, payload, frequency, targeting, and technique analysis
- **IOC Extraction** — Auto-extracts IPs, domains, URLs, emails, file hashes (MD5/SHA1/SHA256), CVEs, and base64 from commands and HTTP requests
- **Behavioral Fingerprinting** — Profiles attacker behavior (typing speed, command patterns, automation detection, skill level)
- **Campaign Correlation** — Groups attacks by IP, technique, timing, and targets with attribution suggestions
- **GeoIP Intelligence** — Simulated GeoIP with 100+ location database, ISP/ASN data, proxy/Tor detection

### SOC Operations (Features 10–13)
- **Interactive World Attack Map** — Plotly scattergeo map showing real-time attack origins with severity gradients
- **SOC Dashboard** — 12-page Streamlit dashboard: Overview, Live Feed, Attack Map, Sessions, Analytics, MITRE Matrix, Campaigns, Alerts, Search, Timeline, Reports, Settings
- **Live Event Streaming** — SSE-based real-time event bus for attacks, logins, commands, and alerts
- **Live Session Viewer** — Active session monitoring with command history, kill/replay, and behavioral fingerprinting

### Deception & Analysis (Features 14–20)
- **Fake Sensitive Files** — 13 realistic decoy generators: credentials CSV, SQL dumps, cloud keys, VPN configs, PGP keys, `.env`, Docker config
- **Canary Tokens** — 8 token types (AWS keys, API keys, database conn strings) with trigger tracking and IP logging
- **Fake File Downloads** — 10 simulated downloadables (configs, backups, invoices, source code)
- **Malware Upload Analysis** — SHA/MD5 hashing, magic byte detection (PE, ELF, PDF, ZIP, scripts), entropy scoring, YARA-like rules
- **Incident Reports** — Auto-generated HTML/JSON reports with executive summary, timeline, IOCs, and MITRE techniques
- **Evidence Collection** — Chain-of-custody evidence packaging with SHA256 hashing
- **Professional Export** — STIX 2.1, OpenIOC XML, YARA rules, CSV, JSON, Splunk formats

### Analytics & Investigation (Features 21–23)
- **Analytics Engine** — Attack trends, service breakdown, peak times heatmap, risk scoring, automation vs manual detection
- **Search & Investigation** — Full-text search across IPs, usernames, commands, paths, dates with pagination
- **Timeline Investigation** — Vertical event timeline with clustering, session replay, and HTML visualization

## Architecture

```
honeypot/
├── honeypot/
│   ├── __init__.py          # Package metadata (v3.0.0)
│   ├── config.py            # YAML configuration loader with validation
│   ├── log.py               # Dual JSON + console logger with colorized alerts
│   ├── database.py          # SQLite database (16 tables, 50+ methods)
│   ├── ssh_server.py        # SSH honeypot (Paramiko) + intel pipeline
│   ├── http_server.py       # HTTP honeypot (Flask) + downloads + uploads
│   ├── ftp_server.py        # FTP honeypot + virtual filesystem
│   ├── telnet_server.py     # Telnet honeypot + fake shell
│   ├── virtual_fs.py        # Virtual filesystem + 30-command shell
│   ├── session_recorder.py  # Session recording & HTML/text replay
│   ├── intel.py             # MITRE ATT&CK, classification, scoring, fingerprinting, campaigns
│   ├── ioc_geo.py           # IOC extraction + GeoIP intelligence
│   ├── content.py           # Fake files, canary tokens, downloads, malware analysis
│   ├── reporting.py         # Incident reports, evidence, exports, analytics, timeline
│   ├── streaming.py         # SSE event streaming server
│   ├── dashboard.py         # 12-page Streamlit SOC dashboard
│   ├── cli.py               # Click-based CLI (20+ commands)
│   ├── attack_simulator.py  # Attack simulation engine
│   └── analytics.py         # Legacy scoring & report generator
├── config/honeypot.yaml     # Extended configuration
├── tests/                   # pytest suite (571 tests)
│   ├── test_virtual_fs.py
│   ├── test_session_recorder.py
│   ├── test_intel.py
│   ├── test_ioc_geo.py
│   ├── test_content.py
│   ├── test_reporting.py
│   ├── test_streaming.py
│   ├── test_database.py
│   ├── test_config.py
│   ├── test_http.py
│   ├── test_ssh.py
│   ├── test_logging.py
│   └── test_simulator.py
├── tools/run_demo.py        # Quick demo script
├── logs/                    # Runtime log output
├── data/                    # Runtime database + host keys
├── requirements.txt
├── setup.py
├── start_honeypot.bat       # One-click launcher
└── LICENSE
```

## Quick Start

```powershell
# 1. Setup
cd honeypot
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
pip install -e .[all]        # Install with dashboard & simulator extras

# 2. Start all services
python -m honeypot start

# 3. (In another terminal) Launch the SOC dashboard
python -m honeypot dashboard
```

Open your browser to `http://localhost:8501` for the full SOC dashboard.

## CLI Commands

| Command | Description |
|---------|-------------|
| `start` | Start all honeypot services (SSH, HTTP, FTP, Telnet) |
| `stop` | Stop all services |
| `status` | Show service status with intelligence module info |
| `stats` | Display enhanced attack statistics |
| `logs` | View or tail log entries |
| `simulate` | Run attack simulations |
| `dashboard` | Launch Streamlit SOC dashboard |
| `report` | Export attacks to CSV/JSON |
| `sessions list` | List active attacker sessions |
| `sessions replay <id>` | Replay a session (text/html/markdown) |
| `intel classify <id>` | Classify an attack |
| `intel mitre <id>` | Show MITRE ATT&CK mapping |
| `intel score <id>` | Show threat intelligence score |
| `intel iocs <id>` | Show extracted IOCs |
| `intel geoip <ip>` | GeoIP lookup |
| `campaigns list` | List detected attack campaigns |
| `alerts list` | View security alerts |
| `search <query>` | Search across all attack data |
| `export csv` | Export to CSV |
| `export stix` | Export to STIX 2.1 format |
| `export openioc` | Export to OpenIOC XML |
| `export yara` | Generate YARA rules |
| `stream start/stop` | Manage event streaming |
| `tokens list/create` | Manage canary tokens |

## SOC Dashboard Pages

1. **Overview** — Live SOC metrics, attack timeline, service distribution, top attackers, recent credentials
2. **Live Feed** — Real-time scrolling attack feed with severity, GeoIP, and MITRE badges
3. **Attack Map** — Interactive world map of attack origins with severity gradients
4. **Sessions** — Active session viewer with command history and behavioral fingerprints
5. **Analytics** — Attack trends, peak times heatmap, risk gauge, automation ratio
6. **Threat Intel** — MITRE ATT&CK matrix, classification breakdown, IOCs table, score histogram
7. **Campaigns** — Attack campaign correlation with timeline visualization
8. **Alerts** — Security alert queue with acknowledge workflow
9. **Search** — Full-text investigation across all data
10. **Timeline** — Event timeline with session replay
11. **Reports** — Generate and export incident reports
12. **Settings** — Dashboard configuration and database management

## Testing

```powershell
pytest -v                    # 571 tests
pytest --cov=honeypot        # With coverage
```

## Configuration

Edit `config/honeypot.yaml` to control all aspects:

- **Services**: Ports, banners, host keys, credentials
- **Intelligence**: Toggle MITRE mapping, classification, scoring, fingerprinting
- **Session**: Recording, replay formats, idle timeout
- **Streaming**: SSE event bus settings
- **Dashboard**: Theme, refresh interval, map/session/live view toggles
- **Content**: Fake files, canary tokens, downloads, upload analysis
- **Reporting**: Auto-generation, export formats (STIX, OpenIOC, YARA)
- **Analytics**: Trend periods, search indexing

## Security Notes

- **Never expose to the internet** without proper isolation (firewall, VLAN, Docker)
- All attacker data is stored locally in SQLite
- The simulated GeoIP database contains no real user data
- Fake credentials and tokens are clearly marked as decoys
- This is a **research and monitoring tool**, not a production security solution

## Backdoor Access

Using the credentials `root` / `S3nt1n3l@2026!` grants elevated access across all services, simulating a backdoor for testing the full attack chain.

## License

MIT
