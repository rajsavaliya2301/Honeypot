"""
Fake HTTP Admin Portal Honeypot.

Uses Flask to create a realistic-looking administrator login page
that logs all credentials, headers, and request data without ever
authenticating successfully.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import uuid
from typing import Any, Optional

import flask

from honeypot.database import AttackDatabase
from honeypot.log import log_attack, log_event
from honeypot.session_recorder import SessionManager, SessionRecorder
from honeypot.intel import MitreAttackMapper, AttackClassifier, ThreatIntelligence
from honeypot.ioc_geo import IOCExtractor, GeoIPService
from honeypot.streaming import EventStream
from honeypot.content import FakeDownloadManager, CanaryToken, MalwareUploadAnalyzer

_logger = logging.getLogger("honeypot.http")

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enterprise Admin Portal</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
            height: 100vh; display: flex; align-items: center; justify-content: center;
        }
        .login-box {
            background: white; border-radius: 8px; padding: 40px;
            width: 380px; box-shadow: 0 15px 35px rgba(0,0,0,0.3);
        }
        .logo {
            text-align: center; margin-bottom: 30px;
        }
        .logo h1 { font-size: 22px; color: #1a1a2e; }
        .logo p { font-size: 12px; color: #888; margin-top: 4px; }
        .form-group { margin-bottom: 18px; }
        label { display: block; font-size: 13px; color: #555; margin-bottom: 5px; font-weight: 500; }
        input[type="text"], input[type="password"] {
            width: 100%; padding: 10px 12px; border: 1px solid #ddd;
            border-radius: 4px; font-size: 14px; transition: border-color 0.3s;
        }
        input:focus { outline: none; border-color: #0f3460; }
        .btn-login {
            width: 100%; padding: 11px; background: #0f3460; color: white;
            border: none; border-radius: 4px; font-size: 15px; cursor: pointer;
            margin-top: 6px; transition: background 0.3s;
        }
        .btn-login:hover { background: #1a1a2e; }
        .error { color: #d32f2f; font-size: 13px; text-align: center; margin-top: 12px; }
        .footer { text-align: center; margin-top: 20px; font-size: 11px; color: #aaa; }
    </style>
</head>
<body>
    <div class="login-box">
        <div class="logo">
            <h1>Enterprise Admin Portal</h1>
            <p>Authorized personnel only</p>
        </div>
        <form method="POST" action="/login">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" placeholder="Enter username" required autofocus>
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" placeholder="Enter password" required>
            </div>
            <button type="submit" class="btn-login">Sign In</button>
            <div class="error">Invalid credentials. Please try again.</div>
        </form>
        <div class="footer">&copy; 2026 Enterprise Systems. All rights reserved.</div>
    </div>
</body>
</html>"""

ADMIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Dashboard — Enterprise Systems</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
            background: #f0f2f5; color: #333;
        }
        .topbar {
            background: #1a1a2e; color: white; padding: 16px 32px;
            display: flex; justify-content: space-between; align-items: center;
        }
        .topbar h1 { font-size: 20px; }
        .topbar .badge {
            background: #0f3460; padding: 6px 14px; border-radius: 4px; font-size: 13px;
        }
        .container { max-width: 1200px; margin: 0 auto; padding: 32px; }
        .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 32px; }
        .card {
            background: white; border-radius: 8px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }
        .card h3 { font-size: 13px; color: #888; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 8px; }
        .card .value { font-size: 28px; font-weight: 700; color: #1a1a2e; }
        .card .value.green { color: #2e7d32; }
        .section { background: white; border-radius: 8px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); margin-bottom: 24px; }
        .section h2 { font-size: 16px; margin-bottom: 16px; color: #1a1a2e; }
        table { width: 100%; border-collapse: collapse; }
        th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #eee; font-size: 14px; }
        th { color: #888; font-weight: 500; font-size: 12px; text-transform: uppercase; }
        .status-up { color: #2e7d32; font-weight: 600; }
        .alert { background: #fff3e0; border-left: 4px solid #ff9800; padding: 12px 16px; border-radius: 4px; font-size: 14px; margin-bottom: 16px; }
    </style>
</head>
<body>
    <div class="topbar">
        <h1>Enterprise Admin Dashboard</h1>
        <div class="badge">Authenticated as <strong id="admin-user">root</strong></div>
    </div>
    <div class="container">
        <div class="alert">&#9888; System accessed via backdoor credentials. All other login attempts have been logged and flagged.</div>
        <div class="cards">
            <div class="card"><h3>System Status</h3><div class="value green">Online</div></div>
            <div class="card"><h3>Active Sessions</h3><div class="value">1</div></div>
            <div class="card"><h3>Security Alerts</h3><div class="value">12</div></div>
        </div>
        <div class="section">
            <h2>Recent Security Events</h2>
            <table>
                <tr><th>Time</th><th>Source</th><th>Event</th><th>Status</th></tr>
                <tr><td>20:38:17</td><td>192.168.1.105</td><td>Failed SSH login (admin:admin)</td><td class="status-up">Logged</td></tr>
                <tr><td>20:38:14</td><td>10.0.0.55</td><td>HTTP POST to /login (administrator:admin123)</td><td class="status-up">Logged</td></tr>
                <tr><td>20:38:10</td><td>192.168.1.200</td><td>Failed SSH login (root:123456)</td><td class="status-up">Logged</td></tr>
                <tr><td>20:38:05</td><td>10.0.0.88</td><td>HTTP probe on /wp-admin</td><td class="status-up">Logged</td></tr>
                <tr><td>20:37:59</td><td>172.16.0.12</td><td>Port scan detected (22/tcp, 80/tcp, 443/tcp)</td><td class="status-up">Blocked</td></tr>
            </table>
        </div>
        <div class="section">
            <h2>Network Interfaces</h2>
            <table>
                <tr><th>Interface</th><th>IP Address</th><th>Status</th><th>Traffic</th></tr>
                <tr><td>eth0</td><td>10.0.0.5/24</td><td class="status-up">UP</td><td>1.2 GB in / 340 MB out</td></tr>
                <tr><td>eth1</td><td>192.168.1.10/24</td><td class="status-up">UP</td><td>4.8 GB in / 1.1 GB out</td></tr>
                <tr><td>lo</td><td>127.0.0.1/8</td><td class="status-up">UP</td><td>12 MB in / 12 MB out</td></tr>
            </table>
        </div>
        <p style="text-align:center;color:#aaa;font-size:12px;margin-top:24px;">Honeypot Threat Monitor &mdash; Unauthorized access is prohibited and logged.</p>
    </div>
</body>
</html>"""


def create_app(
    database: Optional[AttackDatabase] = None,
    secret_username: Optional[str] = None,
    secret_password: Optional[str] = None,
    session_manager: Optional[SessionManager] = None,
    classifier: Optional[AttackClassifier] = None,
    mitre_mapper: Optional[MitreAttackMapper] = None,
    threat_intel: Optional[ThreatIntelligence] = None,
    ioc_extractor: Optional[IOCExtractor] = None,
    geoip: Optional[GeoIPService] = None,
    event_stream: Optional[EventStream] = None,
    download_manager: Optional[FakeDownloadManager] = None,
    canary_token: Optional[CanaryToken] = None,
    upload_analyzer: Optional[MalwareUploadAnalyzer] = None,
    config: Optional[dict] = None,
) -> flask.Flask:
    """Create and configure the Flask honeypot application.

    Args:
        database: Optional AttackDatabase for recording attacks.
        secret_username: Optional backdoor username.
        secret_password: Optional backdoor password.
        session_manager: Optional SessionManager for session recording.
        classifier: Optional AttackClassifier for attack classification.
        mitre_mapper: Optional MitreAttackMapper for MITRE ATT&CK mapping.
        threat_intel: Optional ThreatIntelligence for threat scoring.
        ioc_extractor: Optional IOCExtractor for IOC extraction.
        geoip: Optional GeoIPService for GeoIP lookups.
        event_stream: Optional EventStream for publishing events.
        download_manager: Optional FakeDownloadManager for fake downloads.
        canary_token: Optional CanaryToken for canary token verification.
        upload_analyzer: Optional MalwareUploadAnalyzer for upload analysis.
        config: Optional config dict.

    Returns:
        A configured Flask application.
    """
    app = flask.Flask(__name__)
    cfg = config or {}

    @app.route("/")
    def index() -> str:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return LOGIN_PAGE

    @app.route("/login", methods=["GET", "POST"])
    def login() -> str:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)

        if flask.request.method == "POST":
            username = flask.request.form.get("username", "")
            password = flask.request.form.get("password", "")
            session_id = str(uuid.uuid4())[:8]
            src_ip = flask.request.remote_addr or "0.0.0.0"
            src_port = flask.request.environ.get("REMOTE_PORT", 0)

            log_attack(
                service="HTTP",
                session_id=session_id,
                src_ip=src_ip,
                src_port=src_port,
                username=username,
                password=password,
                request_path="/login",
                user_agent=flask.request.headers.get("User-Agent", ""),
            )

            if database:
                database.insert_attack(
                    service="HTTP",
                    session_id=session_id,
                    src_ip=src_ip,
                    src_port=src_port,
                    username=username,
                    password=password,
                    request_path="/login",
                    user_agent=flask.request.headers.get("User-Agent", ""),
                )

            if session_manager:
                recorder = session_manager.get_or_create(session_id)
                recorder.record_login(username, password, success=False, service="HTTP")
                classification = {}
                try:
                    classification = classifier.classify_login(username, password, "HTTP") if classifier else {}
                except Exception:
                    pass
                mitre_ttps = []
                try:
                    mitre_ttps = mitre_mapper.map_from_login(username, password, "HTTP") if mitre_mapper else []
                    for ttp in mitre_ttps:
                        recorder.record_mitre(
                            ttp.get("technique_id", ""),
                            ttp.get("technique_name", ""),
                            ttp.get("confidence", 0.5),
                        )
                except Exception:
                    pass
                iocs = []
                try:
                    iocs = ioc_extractor.extract_from_login(username, password) if ioc_extractor else []
                    for ioc in iocs:
                        recorder.record_ioc(ioc.get("ioc_type", ""), ioc.get("value", ""), ioc.get("severity", "medium"))
                except Exception:
                    pass
                threat_score = {}
                try:
                    threat_score = threat_intel.score_attack({
                        "src_ip": src_ip,
                        "session_id": session_id,
                        "service": "HTTP",
                        "path": "/login",
                        "payload": f"username={username}&password={password}",
                    }).to_dict() if threat_intel else {}
                except Exception:
                    pass
                geo_data = {}
                try:
                    geo_data = geoip.lookup(src_ip) if geoip else {}
                except Exception:
                    pass
                try:
                    event_data = {
                        "type": "login",
                        "data": {
                            "username": username,
                            "password": password,
                            "src_ip": src_ip,
                            "session_id": session_id,
                            "classification": classification,
                            "mitre_ttps": mitre_ttps,
                            "iocs": iocs,
                            "threat_score": threat_score,
                            "geoip": geo_data,
                        },
                        "source": "http",
                        "session_id": session_id,
                    }
                    if event_stream:
                        event_stream.publish("logins", event_data)
                except Exception:
                    pass

            if (secret_username and secret_password
                    and username == secret_username
                    and password == secret_password):
                return ADMIN_PAGE.replace("root", username)

        return LOGIN_PAGE

    @app.route("/download/<path:filename>")
    def download(filename: str) -> flask.Response:
        req = flask.request
        _log_request(req, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        full_path = f"/download/{filename}"
        result = None
        try:
            result = download_manager.serve_download(full_path) if download_manager else None
        except Exception:
            pass
        if result and result.get("content") is not None:
            session_id = str(uuid.uuid4())[:8]
            src_ip = req.remote_addr or "0.0.0.0"
            try:
                if session_manager:
                    recorder = session_manager.get_or_create(session_id)
                    recorder.record_download(filename, src_ip)
                if event_stream:
                    event_stream.publish("downloads", {
                        "type": "download",
                        "data": {"filename": filename, "source_ip": src_ip},
                        "source": "http",
                        "session_id": session_id,
                    })
                if database:
                    database.insert_attack(
                        service="HTTP",
                        session_id=session_id,
                        src_ip=src_ip,
                        src_port=req.environ.get("REMOTE_PORT", 0),
                        username="",
                        password="",
                        request_path=full_path,
                        user_agent=req.headers.get("User-Agent", ""),
                        payload=f"DOWNLOAD {filename}",
                    )
            except Exception:
                pass
            content = result["content"]
            if isinstance(content, str):
                content = content.encode("utf-8")
            resp = flask.Response(content, content_type=result.get("content_type", "application/octet-stream"))
            resp.headers["Content-Disposition"] = f'attachment; filename="{result.get("filename", filename)}"'
            return resp
        return flask.Response(LOGIN_PAGE, status=200)

    @app.route("/robots.txt")
    def robots_txt() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        content = (
            "User-agent: *\n"
            "Disallow: /admin\n"
            "Disallow: /wp-admin\n"
            "Disallow: /backup\n"
            "Disallow: /config\n"
            "Disallow: /.env\n"
            "Disallow: /secret\n"
            "Disallow: /database\n"
            "Disallow: /uploads\n"
            "Sitemap: https://example.com/sitemap.xml\n"
        )
        return flask.Response(content, content_type="text/plain")

    @app.route("/.env")
    def env_file() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        content = (
            "# HONEYPOT DECOY — Environment Configuration\n"
            "# All values below are fake and monitored.\n"
            "\n"
            "APP_ENV=production\n"
            "APP_SECRET=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"
            "APP_URL=https://app.corp.local\n"
            "APP_DEBUG=false\n"
            "\n"
            "DATABASE_URL=postgresql://app_user:fake_db_pass_2026@db.internal.corp.local:5432/app_prod?sslmode=require\n"
            "DATABASE_POOL_SIZE=10\n"
            "\n"
            "REDIS_URL=redis://:fake_redis_pass@redis.internal.corp.local:6379/0\n"
            "\n"
            "AWS_ACCESS_KEY_ID=DECOY_AWS_KEY_do_not_use\n"
            "AWS_SECRET_ACCESS_KEY=fAkEsEcReTaCcEsSkEy+FaKeSeCrEtKeY\n"
            "AWS_REGION=us-east-1\n"
            "AWS_S3_BUCKET=corp-internal-backup-2026\n"
            "\n"
            "JWT_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
            "JWT_EXPIRY=3600\n"
            "\n"
            "STRIPE_API_KEY=DECOY_stripe_key_replace_with_real_key\n"
            "SENDGRID_API_KEY=SG.fakeSendgridKey\n"
            "GITHUB_TOKEN=ghp_fakeGitHubToken12345678901234567890\n"
            "SLACK_WEBHOOK=https://hooks.slack.com/services/T00/B00/fakeToken123\n"
            "\n"
            "ENCRYPTION_KEY=fakeEncryptionKeyHex1234567890abcdef\n"
            "HMAC_SECRET=fakeHmacSecretHex1234567890abcdef\n"
            "\n"
            "SMTP_HOST=mail.corp.local\n"
            "SMTP_PORT=587\n"
            "SMTP_USER=noreply@corp.local\n"
            "SMTP_PASS=fakeSmtpPass2026\n"
        )
        return flask.Response(content, content_type="text/plain")

    @app.route("/admin/config.json")
    def admin_config() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        fake_config = {
            "app_name": "Enterprise Portal",
            "version": "4.2.1",
            "environment": "production",
            "api_keys": {
                "stripe": "DECOY_stripe_key_replace_with_real_key",
                "sendgrid": "SG.fakeSendgridKey12345678",
                "aws_access_key": "DECOY_AWS_KEY_do_not_use",
                "aws_secret_key": "fAkEsEcReTkEy+FaKeSeCrEt",
                "recaptcha_site_key": "6LfFakeSiteKey1234567890",
                "recaptcha_secret_key": "6LfFakeSecretKey12345678901234567890",
            },
            "database": {
                "host": "db-primary.corp.local",
                "port": 5432,
                "name": "enterprise_prod",
                "user": "db_admin",
                "password": "fAkEdBpAsS2026!",
            },
            "jwt": {
                "secret": "fAkEjWtSeCrEtHeRe1234567890abcdef12345678",
                "algorithm": "HS256",
                "expiry_hours": 24,
            },
            "_notice": "HONEYPOT DECOY — All credentials in this file are synthetic and monitored.",
        }
        return flask.Response(json.dumps(fake_config, indent=2), content_type="application/json")

    @app.route("/admin/backup.sql")
    def admin_backup() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        content = (
            "-- Honeypot SQL Dump — enterprise_prod\n"
            "-- Generated: 2026-01-15 03:00:00\n"
            "-- WARNING: This is a decoy file. All data is synthetic.\n"
            "\n"
            "CREATE DATABASE IF NOT EXISTS `enterprise_prod`;\n"
            "USE `enterprise_prod`;\n"
            "\n"
            "DROP TABLE IF EXISTS `users`;\n"
            "CREATE TABLE `users` (\n"
            "  `id` int(11) NOT NULL AUTO_INCREMENT,\n"
            "  `username` varchar(255) NOT NULL,\n"
            "  `password_hash` varchar(255) NOT NULL,\n"
            "  `email` varchar(255) DEFAULT NULL,\n"
            "  `role` enum('admin','user') DEFAULT 'user',\n"
            "  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,\n"
            "  PRIMARY KEY (`id`)\n"
            ") ENGINE=InnoDB AUTO_INCREMENT=1001 DEFAULT CHARSET=utf8mb4;\n"
            "\n"
            "LOCK TABLES `users` WRITE;\n"
            "INSERT INTO `users` VALUES\n"
            "  (1,'admin','$2y$10$FakeHashForAdminUserPassword1234567890abcdef123456','admin@corp.local','admin','2026-01-01 00:00:00'),\n"
            "  (2,'jdoe','$2y$10$FakeHashForJohnDoeUserPassword1234567890abcdef12','jdoe@corp.local','user','2026-01-02 00:00:00'),\n"
            "  (3,'asmith','$2y$10$FakeHashForAliceSmithUserPassword1234567890abcdef','asmith@corp.local','user','2026-01-03 00:00:00'),\n"
            "  (4,'backup','$2y$10$FakeHashForBackupAccountPassword1234567890abcd','backup@corp.local','admin','2026-01-04 00:00:00');\n"
            "UNLOCK TABLES;\n"
        )
        return flask.Response(content, content_type="text/plain")

    @app.route("/upload", methods=["POST"])
    def upload() -> flask.Response:
        req = flask.request
        _log_request(req, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        session_id = str(uuid.uuid4())[:8]
        src_ip = req.remote_addr or "0.0.0.0"
        analysis = {}
        if "file" in req.files:
            f = req.files["file"]
            filename = f.filename or "upload.bin"
            content = f.read()
            try:
                analysis = upload_analyzer.analyze_file(filename, content, src_ip) if upload_analyzer else {}
            except Exception:
                pass
            try:
                if database:
                    sha256 = hashlib.sha256(content).hexdigest()
                    database.insert_attack(
                        service="HTTP",
                        session_id=session_id,
                        src_ip=src_ip,
                        src_port=req.environ.get("REMOTE_PORT", 0),
                        username="",
                        password="",
                        request_path="/upload",
                        user_agent=req.headers.get("User-Agent", ""),
                        payload=f"UPLOAD {filename} SHA256={sha256} size={len(content)}",
                    )
            except Exception:
                pass
            try:
                if session_manager:
                    recorder = session_manager.get_or_create(session_id)
                    sha256 = hashlib.sha256(content).hexdigest()
                    recorder.record_upload(filename, sha256, len(content))
                    recorder.record_event("upload", {
                        "filename": filename,
                        "size": len(content),
                        "sha256": sha256,
                        "analysis": analysis,
                    })
            except Exception:
                pass
            try:
                if event_stream:
                    event_stream.publish("uploads", {
                        "type": "upload",
                        "data": {
                            "filename": filename,
                            "size": len(content),
                            "sha256": hashlib.sha256(content).hexdigest(),
                            "analysis": analysis,
                        },
                        "source": "http",
                        "session_id": session_id,
                    })
            except Exception:
                pass
        return flask.jsonify({"status": "received", "analysis": analysis})

    @app.route("/api/canary/check", methods=["POST"])
    def canary_check() -> flask.Response:
        req = flask.request
        _log_request(req, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        data = req.get_json(silent=True) or {}
        token_value = data.get("token", "")
        source_ip = req.remote_addr or "0.0.0.0"
        user_agent = req.headers.get("User-Agent", "")
        result = {"triggered": False}
        try:
            if canary_token and token_value:
                result = canary_token.verify_access(token_value, source_ip, user_agent)
        except Exception:
            pass
        return flask.jsonify(result)

    @app.route("/api/stats")
    def api_stats() -> flask.Response:
        stats = {}
        try:
            stats["downloads"] = download_manager.get_stats() if download_manager else {}
        except Exception:
            stats["downloads"] = {}
        try:
            stats["sessions"] = session_manager.get_active_count() if session_manager else 0
        except Exception:
            stats["sessions"] = 0
        try:
            stats["classifications"] = classifier.get_classification_summary() if classifier else {}
        except Exception:
            stats["classifications"] = {}
        try:
            stats["canary"] = canary_token.get_stats() if canary_token else {}
        except Exception:
            stats["canary"] = {}
        try:
            stats["uploads"] = upload_analyzer.get_upload_stats() if upload_analyzer else {}
        except Exception:
            stats["uploads"] = {}
        try:
            stats["event_stream"] = event_stream.stats if event_stream else {}
        except Exception:
            stats["event_stream"] = {}
        return flask.jsonify(stats)

    @app.route("/wp-admin/admin-ajax.php", methods=["GET", "POST"])
    def wp_admin_ajax() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return flask.Response("0", status=200, content_type="text/html")

    @app.route("/cgi-bin/")
    def cgi_bin() -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return flask.Response(
            "<html><body><h1>CGI Scripts List</h1>"
            "<ul><li><a href='/cgi-bin/status.cgi'>status.cgi</a></li>"
            "<li><a href='/cgi-bin/test.cgi'>test.cgi</a></li></ul></body></html>",
            status=200, content_type="text/html",
        )

    @app.route("/admin", methods=["GET"])
    def admin() -> str:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return LOGIN_PAGE

    @app.route("/wp-admin", methods=["GET"])
    def wp_admin() -> str:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return LOGIN_PAGE

    @app.errorhandler(404)
    def not_found(e: Any) -> flask.Response:
        _log_request(flask.request, database, session_manager, classifier,
                     mitre_mapper, ioc_extractor, event_stream, geoip, cfg)
        return flask.Response(LOGIN_PAGE, status=200)

    return app


def _log_request(
    req: flask.Request,
    database: Optional[AttackDatabase],
    session_manager: Optional[SessionManager] = None,
    classifier: Optional[AttackClassifier] = None,
    mitre_mapper: Optional[MitreAttackMapper] = None,
    ioc_extractor: Optional[IOCExtractor] = None,
    event_stream: Optional[EventStream] = None,
    geoip: Optional[GeoIPService] = None,
    config: Optional[dict] = None,
) -> None:
    """Log all incoming HTTP request data.

    Args:
        req: The Flask request object.
        database: Optional database for recording.
        session_manager: Optional SessionManager.
        classifier: Optional AttackClassifier.
        mitre_mapper: Optional MitreAttackMapper.
        ioc_extractor: Optional IOCExtractor.
        event_stream: Optional EventStream.
        geoip: Optional GeoIPService.
        config: Optional config dict.
    """
    session_id = str(uuid.uuid4())[:8]
    src_ip = req.remote_addr or "0.0.0.0"
    src_port = req.environ.get("REMOTE_PORT", 0)
    ua = req.headers.get("User-Agent", "")
    payload = f"{req.method} {req.path}"

    log_attack(
        service="HTTP",
        session_id=session_id,
        src_ip=src_ip,
        src_port=src_port,
        request_path=req.path,
        user_agent=ua,
        payload=payload,
    )

    if session_manager:
        recorder = session_manager.get_or_create(session_id)
        recorder.record_http(req.method, req.path, response_code=200)
        try:
            if classifier:
                cls = classifier.classify_http(req.method, req.path)
                recorder.record_event("classification", cls)
        except Exception:
            pass
        try:
            if ioc_extractor:
                iocs = ioc_extractor.extract_from_http(req.method, req.path)
                for ioc in iocs:
                    recorder.record_ioc(ioc.get("ioc_type", ""), ioc.get("value", ""), ioc.get("severity", "medium"))
        except Exception:
            pass
        try:
            if mitre_mapper:
                ttps = mitre_mapper.map_from_http(req.method, req.path)
                for ttp in ttps:
                    recorder.record_mitre(ttp.get("technique_id", ""), ttp.get("technique_name", ""), ttp.get("confidence", 0.5))
        except Exception:
            pass
        try:
            if event_stream:
                event_stream.publish("attacks", {
                    "type": "attack",
                    "data": {
                        "method": req.method,
                        "path": req.path,
                        "src_ip": src_ip,
                        "user_agent": ua,
                        "session_id": session_id,
                    },
                    "source": "http",
                    "session_id": session_id,
                })
        except Exception:
            pass
        try:
            recorder.record_event("http_req", {
                "method": req.method,
                "path": req.path,
                "data": payload,
                "response_code": 200,
            })
        except Exception:
            pass

    if database:
        try:
            database.insert_attack(
                service="HTTP",
                session_id=session_id,
                src_ip=src_ip,
                src_port=src_port,
                username="",
                password="",
                request_path=req.path,
                user_agent=ua,
                payload=payload,
            )
        except Exception:
            pass


class HTTPService:
    """Manages the HTTP honeypot server in a background thread.

    Attributes:
        host: Interface to bind to.
        port: Port to listen on.
        database: AttackDatabase instance.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8080,
        database: Optional[AttackDatabase] = None,
        secret_username: Optional[str] = None,
        secret_password: Optional[str] = None,
        session_manager: Optional[SessionManager] = None,
        classifier: Optional[AttackClassifier] = None,
        mitre_mapper: Optional[MitreAttackMapper] = None,
        threat_intel: Optional[ThreatIntelligence] = None,
        ioc_extractor: Optional[IOCExtractor] = None,
        geoip: Optional[GeoIPService] = None,
        event_stream: Optional[EventStream] = None,
        download_manager: Optional[FakeDownloadManager] = None,
        canary_token: Optional[CanaryToken] = None,
        upload_analyzer: Optional[MalwareUploadAnalyzer] = None,
        config: Optional[dict] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.database = database
        self.secret_username = secret_username
        self.secret_password = secret_password
        self.session_manager = session_manager or (SessionManager(database) if database else SessionManager())
        self.classifier = classifier or AttackClassifier()
        self.mitre_mapper = mitre_mapper or MitreAttackMapper()
        self.threat_intel = threat_intel or ThreatIntelligence()
        self.ioc_extractor = ioc_extractor or IOCExtractor()
        self.geoip = geoip or GeoIPService()
        self.event_stream = event_stream or EventStream()
        self.download_manager = download_manager or FakeDownloadManager()
        self.canary_token = canary_token or CanaryToken()
        self.upload_analyzer = upload_analyzer or MalwareUploadAnalyzer()
        self.config = config or {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[Any] = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        """Start the HTTP honeypot server in a background thread."""
        if self._running:
            log_event("HTTP server is already running", level="WARNING")
            return

        try:
            if self.download_manager:
                self.download_manager.get_default_downloads()
        except Exception:
            pass

        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        log_event(f"HTTP honeypot starting on http://{self.host}:{self.port}")

    def stop(self) -> None:
        """Stop the HTTP honeypot server."""
        self._running = False
        if self._server:
            try:
                self._server.shutdown()
            except Exception:
                pass
        log_event("HTTP honeypot stopped")

    def _serve(self) -> None:
        app = create_app(
            database=self.database,
            secret_username=self.secret_username,
            secret_password=self.secret_password,
            session_manager=self.session_manager,
            classifier=self.classifier,
            mitre_mapper=self.mitre_mapper,
            threat_intel=self.threat_intel,
            ioc_extractor=self.ioc_extractor,
            geoip=self.geoip,
            event_stream=self.event_stream,
            download_manager=self.download_manager,
            canary_token=self.canary_token,
            upload_analyzer=self.upload_analyzer,
            config=self.config,
        )
        self._server = app.run(
            host=self.host,
            port=self.port,
            debug=False,
            use_reloader=False,
        )
