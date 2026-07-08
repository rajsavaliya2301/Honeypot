from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4


class IncidentReport:
    """Generate structured incident reports from attack data.

    Combines database records, MITRE ATT&CK mapping, GeoIP intelligence,
    and threat scoring into comprehensive reports with executive summaries,
    timelines, IOCs, and recommendations.
    """

    def __init__(
        self,
        db: Any,
        intel_module: Optional[Any] = None,
        geoip_service: Optional[Any] = None,
    ) -> None:
        self._db = db
        self._intel = intel_module
        self._geoip = geoip_service

    def generate_report(self, attack_id: int) -> Dict[str, Any]:
        """Generate a full incident report for a single attack.

        Args:
            attack_id: The database ID of the attack record.

        Returns:
            A report dict with executive summary, timeline, IOCs,
            MITRE techniques, threat score, and recommendations.
        """
        attack = self._get_attack(attack_id)
        if not attack:
            return {'error': f'Attack ID {attack_id} not found'}

        iocs = self._extract_iocs(attack)
        mitre_techs = self._map_mitre(attack)
        threat = self._score_threat(attack, mitre_techs)
        geo = self._lookup_geo(attack.get('src_ip', ''))

        severity = threat.get('severity', 'low') if isinstance(threat, dict) else 'low'
        threat_score = threat.get('overall_score', 0) if isinstance(threat, dict) else 0
        if isinstance(threat, dict) and 'overall_score' not in threat:
            threat_score = threat.get('score', 0)

        incident_type = self._classify_incident(attack, mitre_techs)
        recommendations = self._generate_recommendations(incident_type, severity, iocs)
        timeline = self._build_timeline(attack)
        summary = self._executive_summary(attack, incident_type, threat_score)

        report_id = f'IR-{uuid4().hex[:8].upper()}'

        return {
            'report_id': report_id,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'attack_id': attack_id,
            'executive_summary': summary,
            'timeline': timeline,
            'indicators_of_compromise': iocs,
            'mitre_techniques': mitre_techs,
            'threat_score': threat_score,
            'sources': {'database': str(self._db.db_path) if hasattr(self._db, 'db_path') else 'in-memory', 'attack_data': attack},
            'affected_services': [attack.get('service', 'unknown')],
            'attribution': geo if geo else {},
            'recommendations': recommendations,
            'severity': severity,
            'incident_type': incident_type,
        }

    def generate_session_report(self, session_data: dict) -> Dict[str, Any]:
        """Generate a report from full session data.

        Args:
            session_data: A dict containing session events and metadata.

        Returns:
            A comprehensive session report dict.
        """
        attacks: List[Dict[str, Any]] = session_data.get('events', session_data.get('attacks', []))
        if not attacks:
            attack = session_data
        else:
            attack = attacks[0] if attacks else session_data

        iocs = self._extract_iocs(attack)
        mitre_techs = self._map_mitre(attack)
        threat = self._score_threat(attack, mitre_techs)
        geo = self._lookup_geo(attack.get('src_ip', ''))

        severity = threat.get('severity', 'low') if isinstance(threat, dict) else 'low'
        threat_score = threat.get('overall_score', 0) if isinstance(threat, dict) else 0

        all_iocs: List[Dict[str, Any]] = list(iocs)
        all_techs: List[Dict[str, Any]] = list(mitre_techs)

        for evt in attacks[1:]:
            all_iocs.extend(self._extract_iocs(evt))
            all_techs.extend(self._map_mitre(evt))

        seen_iocs: set = set()
        deduped_iocs: List[Dict[str, Any]] = []
        for ioc in all_iocs:
            key = f"{ioc.get('ioc_type', '')}::{ioc.get('value', '')}"
            if key not in seen_iocs:
                seen_iocs.add(key)
                deduped_iocs.append(ioc)

        seen_techs: set = set()
        deduped_techs: List[Dict[str, Any]] = []
        for t in all_techs:
            tid = t.get('technique_id', t.get('id', ''))
            if tid not in seen_techs:
                seen_techs.add(tid)
                deduped_techs.append(t)

        incident_type = self._classify_incident(attack, mitre_techs)
        recommendations = self._generate_recommendations(incident_type, severity, deduped_iocs)
        timeline = self._build_timeline(attack)
        summary = self._executive_summary(attack, incident_type, threat_score)

        session_id = session_data.get('session_id', attack.get('session_id', f'session-{uuid4().hex[:8]}'))

        return {
            'report_id': f'SR-{uuid4().hex[:8].upper()}',
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'session_id': session_id,
            'executive_summary': summary,
            'timeline': timeline,
            'indicators_of_compromise': deduped_iocs,
            'mitre_techniques': deduped_techs,
            'threat_score': threat_score,
            'sources': {'session_data': session_data},
            'affected_services': list(set(a.get('service', 'unknown') for a in attacks)),
            'attribution': geo if geo else {},
            'recommendations': recommendations,
            'severity': severity,
            'incident_type': incident_type,
        }

    def generate_summary_report(self, attack_ids: List[int]) -> Dict[str, Any]:
        """Generate a summary report covering multiple attacks.

        Args:
            attack_ids: A list of attack database IDs.

        Returns:
            A summary report dict with aggregate statistics.
        """
        reports: List[Dict[str, Any]] = []
        all_iocs: List[Dict[str, Any]] = []
        all_techs: List[Dict[str, Any]] = []
        severity_counts: Counter = Counter()
        services: Counter = Counter()
        total_score = 0

        for aid in attack_ids:
            report = self.generate_report(aid)
            if 'error' in report:
                continue
            reports.append(report)
            all_iocs.extend(report.get('indicators_of_compromise', []))
            all_techs.extend(report.get('mitre_techniques', []))
            severity_counts[report.get('severity', 'low')] += 1
            for svc in report.get('affected_services', []):
                services[svc] += 1
            total_score += report.get('threat_score', 0)

        avg_score = total_score / max(len(reports), 1)
        top_severity = severity_counts.most_common(1)[0][0] if severity_counts else 'low'

        seen_iocs: set = set()
        deduped_iocs: List[Dict[str, Any]] = []
        for ioc in all_iocs:
            key = f"{ioc.get('ioc_type', '')}::{ioc.get('value', '')}"
            if key not in seen_iocs:
                seen_iocs.add(key)
                deduped_iocs.append(ioc)

        seen_techs: set = set()
        deduped_techs: List[Dict[str, Any]] = []
        for t in all_techs:
            tid = t.get('technique_id', t.get('id', ''))
            if tid not in seen_techs:
                seen_techs.add(tid)
                deduped_techs.append(t)

        return {
            'report_id': f'SUM-{uuid4().hex[:8].upper()}',
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'attack_count': len(reports),
            'attack_ids': attack_ids,
            'executive_summary': f'Summary of {len(reports)} incidents. Average threat score: {avg_score:.0f}. Top severity: {top_severity}. Total IOCs: {len(deduped_iocs)}.',
            'indicators_of_compromise': deduped_iocs[:50],
            'mitre_techniques': deduped_techs[:20],
            'threat_score': int(avg_score),
            'severity': top_severity,
            'affected_services': dict(services.most_common()),
            'severity_breakdown': dict(severity_counts),
            'recommendations': ['Review all attacks in this batch', f'Average threat score: {avg_score:.0f}', f'Most targeted service: {services.most_common(1)[0][0] if services else "N/A"}'],
        }

    @staticmethod
    def to_json(report: dict) -> str:
        """Serialize a report to a JSON string.

        Args:
            report: The report dictionary.

        Returns:
            Pretty-printed JSON string.
        """
        return json.dumps(report, indent=2, default=str)

    @staticmethod
    def to_html(report: dict) -> str:
        """Generate a dark-theme SOC-style HTML report.

        Args:
            report: The report dictionary.

        Returns:
            A complete HTML page with embedded CSS.
        """
        def _v(d: dict, key: str, default: str = 'N/A') -> str:
            val = d.get(key, default)
            if val is None:
                return 'N/A'
            return str(val)

        exec_summary = _v(report, 'executive_summary')
        rid = _v(report, 'report_id')
        severity = _v(report, 'severity')
        incident_type = _v(report, 'incident_type')
        ts = _v(report, 'generated_at')
        score = report.get('threat_score', 0)

        iocs_html = ''
        for ioc in report.get('indicators_of_compromise', [])[:30]:
            iocs_html += f'<tr><td>{html.escape(_v(ioc, "ioc_type"))}</td><td class="mono">{html.escape(_v(ioc, "value"))[:80]}</td><td class="sev-{html.escape(_v(ioc, "severity"))}">{html.escape(_v(ioc, "severity"))}</td></tr>\n'

        mitre_html = ''
        for t in report.get('mitre_techniques', [])[:15]:
            mitre_html += f'<tr><td>{html.escape(_v(t, "technique_id"))}</td><td>{html.escape(_v(t, "technique_name"))}</td><td>{html.escape(_v(t, "tactic"))}</td><td>{_v(t, "confidence", "0.0")}</td></tr>\n'

        recs_html = ''
        for i, rec in enumerate(report.get('recommendations', []), 1):
            recs_html += f'<li>Recommendation {i}: {html.escape(str(rec))}</li>\n'

        tl_html = ''
        for evt in report.get('timeline', [])[:20]:
            tl_html += f'<tr><td>{html.escape(_v(evt, "timestamp"))}</td><td>{html.escape(_v(evt, "event", _v(evt, "type")))}</td><td>{html.escape(_v(evt, "detail", ""))}</td></tr>\n'

        sev_color = '#ff0000' if score >= 70 else '#ff8800' if score >= 40 else '#cccc00' if score >= 20 else '#00cc00'

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Incident Report — {html.escape(rid)}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ background: #0a0e0a; color: #c0c8c0; font-family: 'Segoe UI', Arial, sans-serif; padding: 30px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  .header {{ background: linear-gradient(135deg, #0d1a0d, #1a2a1a); border: 1px solid #1a3a1a; border-radius: 8px; padding: 24px; margin-bottom: 24px; }}
  .header h1 {{ color: #33ff33; font-size: 24px; margin-bottom: 8px; }}
  .header .meta {{ color: #558855; font-size: 14px; }}
  .severity-badge {{ display: inline-block; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 13px; background: {sev_color}; color: #000; }}
  .score-display {{ font-size: 36px; font-weight: bold; color: {sev_color}; text-align: center; padding: 10px; }}
  .section {{ background: #0f140f; border: 1px solid #1a2a1a; border-radius: 6px; padding: 20px; margin-bottom: 20px; }}
  .section h2 {{ color: #33ff33; font-size: 18px; margin-bottom: 12px; border-bottom: 1px solid #1a2a1a; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid #1a3a1a; color: #33ff33; font-weight: normal; }}
  td {{ padding: 6px; border-bottom: 1px solid #111811; }}
  tr:hover td {{ background: #141c14; }}
  .mono {{ font-family: 'Courier New', monospace; font-size: 12px; color: #88cc88; }}
  .sev-critical {{ color: #ff3333; }}
  .sev-high {{ color: #ff8833; }}
  .sev-medium {{ color: #cccc00; }}
  .sev-low {{ color: #88cc88; }}
  ul {{ padding-left: 20px; }}
  li {{ padding: 4px 0; color: #a0b0a0; }}
  .footer {{ text-align: center; color: #335533; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>&#128308; Incident Report</h1>
    <div class="meta">
      <strong>Report ID:</strong> {html.escape(rid)}<br>
      <strong>Generated:</strong> {html.escape(ts)}<br>
      <strong>Type:</strong> {html.escape(incident_type)} &nbsp;
      <span class="severity-badge">{html.escape(severity.upper())}</span>
    </div>
  </div>

  <div class="section">
    <h2>Executive Summary</h2>
    <p style="color:#a0b0a0; line-height:1.6;">{html.escape(exec_summary)}</p>
    <div class="score-display">{score}/100</div>
  </div>

  <div class="section">
    <h2>Timeline</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Event</th><th>Detail</th></tr></thead>
      <tbody>{tl_html or '<tr><td colspan="3" style="color:#555">No timeline data</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Indicators of Compromise</h2>
    <table>
      <thead><tr><th>Type</th><th>Value</th><th>Severity</th></tr></thead>
      <tbody>{iocs_html or '<tr><td colspan="3" style="color:#555">No IOCs</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>MITRE ATT&CK Techniques</h2>
    <table>
      <thead><tr><th>ID</th><th>Name</th><th>Tactic</th><th>Confidence</th></tr></thead>
      <tbody>{mitre_html or '<tr><td colspan="4" style="color:#555">No MITRE data</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Recommendations</h2>
    <ul>{recs_html or '<li style="color:#555">No recommendations</li>'}</ul>
  </div>

  <div class="footer">Honeypot Incident Report — Confidential</div>
</div>
</body>
</html>'''

    def _get_attack(self, attack_id: int) -> Optional[Dict[str, Any]]:
        try:
            if hasattr(self._db, 'get_recent_attacks'):
                attacks = self._db.get_recent_attacks(1000)
                for a in attacks:
                    if a.get('id') == attack_id:
                        return a
            return None
        except Exception:
            return None

    def _extract_iocs(self, attack: dict) -> List[Dict[str, Any]]:
        try:
            from honeypot.ioc_geo import IOCExtractor
            extractor = IOCExtractor()
            return extractor.extract_all(attack)
        except ImportError:
            return []

    def _map_mitre(self, attack: dict) -> List[Dict[str, Any]]:
        try:
            from honeypot.intel import MitreAttackMapper
            mapper = MitreAttackMapper()
            service = attack.get('service', '')
            payload = attack.get('payload', '')
            username = attack.get('username', '')
            password = attack.get('password', '')

            if service.upper() in ('SSH', 'TELNET', 'FTP'):
                return mapper.map_from_login(username, password, service)
            if service.upper() in ('HTTP', 'HTTPS'):
                return mapper.map_from_http('GET', attack.get('request_path', ''), payload)
            if payload:
                return mapper.map_from_command(payload)
            return []
        except ImportError:
            return []

    def _score_threat(self, attack: dict, mitre_techs: List[dict]) -> Dict[str, Any]:
        if self._intel is not None:
            try:
                result = self._intel.score_attack(attack)
                if hasattr(result, 'to_dict'):
                    return result.to_dict()
                if isinstance(result, dict):
                    return result
                return {'overall_score': 0, 'severity': 'low', 'confidence': 0.0}
            except Exception:
                pass

        score = 0
        svc = attack.get('service', '').upper()
        if svc in ('SSH', 'TELNET'):
            score += 20
        if attack.get('payload', ''):
            payload = attack['payload'].lower()
            if any(kw in payload for kw in ('wget', 'curl', '/etc/shadow', 'base64', 'sudo')):
                score += 25
            if any(kw in payload for kw in ('/dev/tcp/', 'bash -i', 'drop table')):
                score += 40
        if mitre_techs:
            max_conf = max(t.get('confidence', 0) for t in mitre_techs)
            score += int(max_conf * 30)
        severity = 'critical' if score >= 75 else 'high' if score >= 50 else 'medium' if score >= 25 else 'low'
        return {'overall_score': min(100, score), 'severity': severity, 'confidence': round(min(1.0, score / 100 + 0.2), 2)}

    def _lookup_geo(self, ip_address: str) -> Dict[str, Any]:
        if ip_address and self._geoip is not None:
            try:
                return self._geoip.lookup(ip_address)
            except Exception:
                pass
        return {}

    @staticmethod
    def _classify_incident(attack: dict, mitre_techs: List[dict]) -> str:
        svc = attack.get('service', '').upper()
        payload = (attack.get('payload', '') or '').lower()
        path = (attack.get('request_path', '') or '').lower()

        if svc == 'HTTP':
            if re.search(r'(select|union|drop|insert|delete|\' or |1=1)', payload) or re.search(r'(select|union|drop|insert|delete|\' or |1=1)', path):
                return 'sql_injection'
            if re.search(r'(<script|onerror=|onload=|javascript:|alert\s*\()', payload):
                return 'xss_attempt'
            if re.search(r'(\.\./|\.\.\\|%2e%2e/)', path):
                return 'path_traversal'
            if re.search(r'(/admin|/wp-admin|/\.git|/\.env|/config|/phpmyadmin)', path):
                return 'directory_enumeration'
            if re.search(r'(cmd=|exec=|system\(|passthru|shell_exec|`.*`)', payload):
                return 'command_injection'
            return 'http_probing'

        if svc in ('SSH', 'TELNET'):
            username = (attack.get('username', '') or '').lower()
            password = (attack.get('password', '') or '').lower()
            if username in ('admin', 'root', 'administrator', 'sa') and password in ('password', '123456', 'admin', 'root'):
                return 'default_credential_attempt'
            if payload and re.search(r'(wget|curl|nc|bash|python|perl)', payload):
                return 'post_auth_exploitation'
            return 'brute_force_login'

        if svc == 'FTP':
            return 'ftp_enumeration'

        return 'suspicious_activity'

    @staticmethod
    def _generate_recommendations(incident_type: str, severity: str, iocs: List[dict]) -> List[str]:
        recs: List[str] = []
        if severity in ('high', 'critical'):
            recs.append('Immediately block the attacking IP addresses at the firewall.')
            recs.append('Review and rotate any potentially compromised credentials.')
        if incident_type == 'sql_injection':
            recs.append('Implement parameterized queries and input validation.')
            recs.append('Deploy a WAF with SQL injection detection rules.')
        elif incident_type == 'xss_attempt':
            recs.append('Implement Content Security Policy headers.')
            recs.append('Sanitize all user-supplied input before rendering.')
        elif incident_type == 'path_traversal':
            recs.append('Restrict file system access for the web application.')
            recs.append('Validate and sanitize all file path inputs.')
        elif incident_type == 'brute_force_login':
            recs.append('Enforce account lockout policies after failed attempts.')
            recs.append('Implement rate limiting on authentication endpoints.')
        elif incident_type == 'default_credential_attempt':
            recs.append('Disable all default accounts and enforce strong password policies.')
            recs.append('Audit all service accounts for default credentials.')
        elif incident_type == 'command_injection':
            recs.append('Avoid using shell execution functions with user input.')
            recs.append('Use allow-lists for permitted commands and arguments.')

        recs.append('Enable detailed logging and monitoring for the affected services.')
        recs.append('Correlate this incident with other events from the same source IP.')
        return recs

    @staticmethod
    def _build_timeline(attack: dict) -> List[Dict[str, Any]]:
        timeline: List[Dict[str, Any]] = []
        ts = attack.get('timestamp', datetime.now(timezone.utc).isoformat())
        timeline.append({'timestamp': ts, 'event': 'attack_detected', 'detail': f"Service: {attack.get('service', '?')} from {attack.get('src_ip', '?')}"})
        payload = attack.get('payload', '')
        if payload:
            timeline.append({'timestamp': ts, 'event': 'payload_received', 'detail': payload[:200]})
        username = attack.get('username', '')
        if username:
            timeline.append({'timestamp': ts, 'event': 'login_attempt', 'detail': f"Username: {username}"})
        return timeline

    @staticmethod
    def _executive_summary(attack: dict, incident_type: str, threat_score: int) -> str:
        svc = attack.get('service', 'unknown')
        src_ip = attack.get('src_ip', 'unknown')
        severity_label = 'critical' if threat_score >= 75 else 'high' if threat_score >= 50 else 'medium' if threat_score >= 25 else 'low'
        return (
            f'A {severity_label}-severity {incident_type.replace("_", " ")} incident was detected '
            f'on the {svc} service from source IP {src_ip}. '
            f'The threat was assessed with a score of {threat_score}/100. '
            f'Immediate investigation and containment measures are recommended to prevent potential compromise.'
        )


class EvidenceCollector:
    """Collect, hash, and package forensic evidence for attacks.

    Gathers raw payloads, session data, IOCs, and classification results
    to build a complete evidence package with chain of custody.
    """

    def __init__(self) -> None:
        self._custody_log: List[Dict[str, Any]] = []

    def collect_attack_evidence(self, attack_id: int, db: Any) -> Dict[str, Any]:
        """Collect all evidence for a single attack.

        Args:
            attack_id: The database ID of the attack record.
            db: Database instance with ``get_recent_attacks`` method.

        Returns:
            An evidence dict with raw data, metadata, and hash.
        """
        attack = None
        try:
            attacks = db.get_recent_attacks(1000)
            for a in attacks:
                if a.get('id') == attack_id:
                    attack = a
                    break
        except Exception:
            pass

        if not attack:
            return {'error': f'Attack ID {attack_id} not found'}

        evidence_id = f'EVI-{uuid4().hex[:12].upper()}'
        timestamp = datetime.now(timezone.utc).isoformat()

        evidence: Dict[str, Any] = {
            'evidence_id': evidence_id,
            'attack_id': attack_id,
            'collected_at': timestamp,
            'collector': 'EvidenceCollector',
            'raw_payloads': {'payload': attack.get('payload', ''), 'raw_data': attack.get('raw_data', '')},
            'timestamps': {'attack_time': attack.get('timestamp', ''), 'collected_at': timestamp},
            'network_data': {'src_ip': attack.get('src_ip', ''), 'src_port': attack.get('src_port', 0), 'service': attack.get('service', '')},
            'session_data': {'session_id': attack.get('session_id', ''), 'username': attack.get('username', ''), 'user_agent': attack.get('user_agent', '')},
            'related_iocs': self._extract_iocs_from_attack(attack),
            'classification_results': self._classify_attack(attack),
        }

        evidence_hash = self.generate_evidence_hash(evidence)
        evidence['evidence_hash'] = evidence_hash

        self._custody_log.append({
            'evidence_id': evidence_id,
            'action': 'collected',
            'timestamp': timestamp,
            'actor': 'EvidenceCollector',
        })

        return evidence

    def collect_session_evidence(self, session_id: str, db: Any) -> Dict[str, Any]:
        """Collect evidence for an entire session.

        Args:
            session_id: The session identifier.
            db: Database instance.

        Returns:
            An evidence dict aggregating all attacks in the session.
        """
        session_attacks: List[Dict[str, Any]] = []
        try:
            attacks = db.get_recent_attacks(10000)
            for a in attacks:
                if a.get('session_id') == session_id:
                    session_attacks.append(a)
        except Exception:
            pass

        payloads: List[str] = []
        timestamps: List[str] = []
        ips: set = set()
        usernames: set = set()
        services: set = set()
        all_iocs: List[Dict[str, Any]] = []

        for a in session_attacks:
            if a.get('payload'):
                payloads.append(a['payload'])
            if a.get('timestamp'):
                timestamps.append(a['timestamp'])
            if a.get('src_ip'):
                ips.add(a['src_ip'])
            if a.get('username'):
                usernames.add(a['username'])
            if a.get('service'):
                services.add(a['service'])
            all_iocs.extend(self._extract_iocs_from_attack(a))

        evidence_id = f'EVI-{uuid4().hex[:12].upper()}'
        timestamp = datetime.now(timezone.utc).isoformat()

        evidence: Dict[str, Any] = {
            'evidence_id': evidence_id,
            'session_id': session_id,
            'collected_at': timestamp,
            'collector': 'EvidenceCollector',
            'attack_count': len(session_attacks),
            'raw_payloads': payloads,
            'timestamps': {'first': min(timestamps) if timestamps else '', 'last': max(timestamps) if timestamps else '', 'collected_at': timestamp},
            'network_data': {'src_ips': list(ips), 'services': list(services)},
            'session_data': {'session_id': session_id, 'usernames': list(usernames)},
            'related_iocs': all_iocs,
            'classification_results': {},
        }

        evidence_hash = self.generate_evidence_hash(evidence)
        evidence['evidence_hash'] = evidence_hash

        self._custody_log.append({
            'evidence_id': evidence_id,
            'action': 'session_collected',
            'timestamp': timestamp,
            'actor': 'EvidenceCollector',
        })

        return evidence

    @staticmethod
    def package_evidence(evidence: dict, format: str = 'zip') -> Dict[str, Any]:
        """Package evidence for export (simulated).

        Args:
            evidence: The evidence dict to package.
            format: The package format ('zip', 'tar', 'json').

        Returns:
            A metadata dict describing the package.
        """
        evidence_json = json.dumps(evidence, default=str, indent=2)
        return {
            'package_id': f'PKG-{uuid4().hex[:8].upper()}',
            'format': format,
            'evidence_id': evidence.get('evidence_id', 'unknown'),
            'size_bytes': len(evidence_json.encode('utf-8')),
            'items_count': len(evidence),
            'packaged_at': datetime.now(timezone.utc).isoformat(),
            'content_type': f'application/{format}',
            'simulated': True,
        }

    @staticmethod
    def generate_evidence_hash(evidence: dict) -> str:
        """Generate a SHA-256 hash of the evidence for integrity verification.

        Args:
            evidence: The evidence dictionary.

        Returns:
            A SHA-256 hex digest string.
        """
        canonical = json.dumps(evidence, sort_keys=True, default=str, separators=(',', ':'))
        return hashlib.sha256(canonical.encode('utf-8')).hexdigest()

    def get_evidence_chain_of_custody(self, evidence_id: str) -> List[Dict[str, Any]]:
        """Return the chain of custody log for a given evidence item.

        Args:
            evidence_id: The evidence identifier.

        Returns:
            List of custody log entries.
        """
        return [entry for entry in self._custody_log if entry.get('evidence_id') == evidence_id]

    @staticmethod
    def _extract_iocs_from_attack(attack: dict) -> List[Dict[str, Any]]:
        try:
            from honeypot.ioc_geo import IOCExtractor
            extractor = IOCExtractor()
            return extractor.extract_all(attack)
        except ImportError:
            return []

    @staticmethod
    def _classify_attack(attack: dict) -> Dict[str, Any]:
        try:
            from honeypot.intel import AttackClassifier
            classifier = AttackClassifier()
            svc = attack.get('service', '').upper()
            if svc in ('SSH', 'TELNET'):
                return classifier.classify_login(attack.get('username', ''), attack.get('password', ''), svc)
            if svc in ('HTTP', 'HTTPS'):
                return classifier.classify_http('GET', attack.get('request_path', ''), attack.get('payload', ''))
            payload = attack.get('payload', '')
            if payload:
                return classifier.classify_command(payload)
            return {'attack_type': 'unknown', 'confidence': 0.1, 'severity': 'low', 'reasoning': 'No data to classify'}
        except ImportError:
            return {'attack_type': 'unknown', 'confidence': 0.0, 'severity': 'low', 'reasoning': 'Classification unavailable'}


class ExportFormats:
    """Convert attack data between various export formats.

    Supports STIX 2.1, OpenIOC XML, YARA rules, CSV, JSON,
    Splunk-friendly JSON, and combined CSV with IOCs.
    """

    @staticmethod
    def to_stix(data: dict) -> str:
        """Convert attack data to STIX 2.1 JSON format.

        Creates proper STIX objects: Indicator, ObservedData,
        AttackPattern, and Campaign.

        Args:
            data: Attack data dictionary.

        Returns:
            A STIX 2.1 bundle as a JSON string.
        """
        stix_objects: List[Dict[str, Any]] = []
        now = datetime.now(timezone.utc).isoformat()
        identity_id = f"identity--{uuid4().hex[:16]}"

        stix_objects.append({
            'type': 'identity',
            'id': identity_id,
            'created': now,
            'modified': now,
            'name': 'Honeypot Project',
            'identity_class': 'organization',
        })

        observed_id = f"observed-data--{uuid4().hex[:16]}"
        src_ip = data.get('src_ip', 'unknown')
        stix_objects.append({
            'type': 'observed-data',
            'id': observed_id,
            'created': now,
            'modified': now,
            'first_observed': data.get('timestamp', now),
            'last_observed': data.get('timestamp', now),
            'number_observed': 1,
            'objects': {
                '0': {'type': 'ipv4-addr', 'value': src_ip},
                '1': {'type': 'network-traffic', 'src_ref': '0', 'protocols': [data.get('service', 'tcp').lower()]},
                '2': {'type': 'user-account', 'user_id': data.get('username', '')},
            },
        })

        indicator_id = f"indicator--{uuid4().hex[:16]}"
        stix_objects.append({
            'type': 'indicator',
            'id': indicator_id,
            'created': now,
            'modified': now,
            'name': f"Malicious activity from {src_ip}",
            'pattern': f"[ipv4-addr:value = '{src_ip}']",
            'pattern_type': 'stix',
            'valid_from': now,
            'labels': ['malicious-activity', data.get('service', 'unknown')],
        })

        payload = data.get('payload', '')
        if payload:
            stix_objects.append({
                'type': 'indicator',
                'id': f"indicator--{uuid4().hex[:16]}",
                'created': now,
                'modified': now,
                'name': 'Payload indicator',
                'pattern': f"[file:content_ref.value = '{payload[:100]}']",
                'pattern_type': 'stix',
                'valid_from': now,
                'labels': ['payload'],
            })

        attack_pattern_id = f"attack-pattern--{uuid4().hex[:16]}"
        stix_objects.append({
            'type': 'attack-pattern',
            'id': attack_pattern_id,
            'created': now,
            'modified': now,
            'name': f"Attack on {data.get('service', 'unknown')} service",
            'description': f"Attack detected from {src_ip} targeting {data.get('service', 'unknown')}",
        })

        campaign_id = f"campaign--{uuid4().hex[:16]}"
        stix_objects.append({
            'type': 'campaign',
            'id': campaign_id,
            'created': now,
            'modified': now,
            'name': f"Campaign targeting {data.get('service', 'unknown')}",
            'description': f"Observed attack from {src_ip}",
            'aliases': [f"camp-{uuid4().hex[:6]}"],
        })

        bundle = {
            'type': 'bundle',
            'id': f"bundle--{uuid4().hex[:16]}",
            'spec_version': '2.1',
            'created': now,
            'objects': stix_objects,
        }

        return json.dumps(bundle, indent=2)

    @staticmethod
    def to_openioc(data: dict) -> str:
        """Convert attack data to OpenIOC XML format.

        Args:
            data: Attack data dictionary.

        Returns:
            An XML string in OpenIOC format.
        """
        ts = datetime.now(timezone.utc).isoformat()
        src_ip = data.get('src_ip', '')
        username = data.get('username', '')
        payload = data.get('payload', '')

        items = []
        if src_ip:
            items.append(f'      <IndicatorItem id="ii-{uuid4().hex[:8]}" condition="is">\n        <Context document="Network" search="Network:IP"/>\n        <Content type="string">{_xml_escape(src_ip)}</Content>\n      </IndicatorItem>')
        if username:
            items.append(f'      <IndicatorItem id="ii-{uuid4().hex[:8]}" condition="is">\n        <Context document="User" search="User:UserName"/>\n        <Content type="string">{_xml_escape(username)}</Content>\n      </IndicatorItem>')
        if payload:
            items.append(f'      <IndicatorItem id="ii-{uuid4().hex[:8]}" condition="contains">\n        <Context document="Process" search="Process:CommandLine"/>\n        <Content type="string">{_xml_escape(payload[:200])}</Content>\n      </IndicatorItem>')

        return f'''<?xml version="1.0" encoding="utf-8"?>
<ioc xmlns="http://schemas.mandiant.com/2010/ioc">
  <short_description>Honeypot attack IOCs</short_description>
  <description>Indicators from {src_ip} targeting {data.get('service', 'unknown')}</description>
  <generated_at>{ts}</generated_at>
  <definition>
    <Indicator operator="OR" id="ioc-root">
{chr(10).join(items)}
    </Indicator>
  </definition>
</ioc>'''

    @staticmethod
    def to_yara(data: dict, rule_name: str = 'honeypot_rule') -> str:
        """Generate a YARA rule from attack IOCs.

        Args:
            data: Attack data dictionary.
            rule_name: The YARA rule name.

        Returns:
            A YARA rule string.
        """
        payload = data.get('payload', '')
        path = data.get('request_path', '')
        username = data.get('username', '')

        strings: List[str] = []
        idx = 1
        for val in [payload, path, username]:
            if val and len(val) > 2:
                escaped = val.replace('\\', '\\\\').replace('"', '\\"')
                strings.append(f'        $s{idx} = "{escaped}" nocase')
                idx += 1

        if not strings:
            strings.append('        $s1 = ""')

        ts = datetime.now(timezone.utc).isoformat()
        return f'''rule {rule_name}
{{
    meta:
        description = "YARA rule from honeypot attack data"
        generated = "{ts}"
        source_ip = "{data.get('src_ip', 'unknown')}"
        service = "{data.get('service', 'unknown')}"
    strings:
{chr(10).join(strings)}
    condition:
        any of them
}}'''

    @staticmethod
    def to_csv(attacks: List[dict]) -> str:
        """Convert a list of attacks to CSV format.

        Args:
            attacks: List of attack dictionaries.

        Returns:
            A CSV-formatted string.
        """
        if not attacks:
            return 'timestamp,service,src_ip,src_port,username,password,payload,request_path,user_agent\n'
        output = io.StringIO()
        fieldnames = ['timestamp', 'service', 'src_ip', 'src_port', 'username', 'password', 'payload', 'request_path', 'user_agent']
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for a in attacks:
            writer.writerow({k: a.get(k, '') for k in fieldnames})
        return output.getvalue()

    @staticmethod
    def to_json(attacks: List[dict]) -> str:
        """Convert a list of attacks to a pretty-printed JSON string.

        Args:
            attacks: List of attack dictionaries.

        Returns:
            A JSON string.
        """
        return json.dumps(attacks, indent=2, default=str)

    @staticmethod
    def to_pdf(data: dict) -> str:
        """Generate an HTML representation simulating a PDF report.

        Args:
            data: Attack data or report dictionary.

        Returns:
            An HTML string styled to resemble a PDF page.
        """
        svc = data.get('service', 'unknown')
        src_ip = data.get('src_ip', 'unknown')
        ts = data.get('timestamp', datetime.now(timezone.utc).isoformat())
        username = data.get('username', '')
        payload = data.get('payload', '')
        path = data.get('request_path', '')

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PDF Report — {html.escape(src_ip)}</title>
<style>
  @page {{ size: A4; margin: 20mm; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; font-size: 12pt; color: #222; line-height: 1.5; max-width: 210mm; margin: 0 auto; padding: 20mm; background: #fff; }}
  h1 {{ font-size: 20pt; color: #c00; border-bottom: 2px solid #c00; padding-bottom: 6px; }}
  h2 {{ font-size: 14pt; color: #333; margin-top: 20px; }}
  table {{ width: 100%%; border-collapse: collapse; margin: 10px 0; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; font-size: 10pt; }}
  th {{ background: #f0f0f0; }}
  .field {{ font-weight: bold; color: #555; }}
  .value {{ font-family: 'Courier New', monospace; font-size: 10pt; }}
  .footer {{ margin-top: 30px; font-size: 9pt; color: #999; text-align: center; border-top: 1px solid #ddd; padding-top: 10px; }}
</style>
</head>
<body>
<h1>Honeypot Attack Report</h1>
<table>
  <tr><td class="field">Timestamp</td><td class="value">{html.escape(ts)}</td></tr>
  <tr><td class="field">Service</td><td class="value">{html.escape(svc)}</td></tr>
  <tr><td class="field">Source IP</td><td class="value">{html.escape(src_ip)}</td></tr>
  <tr><td class="field">Username</td><td class="value">{html.escape(username)}</td></tr>
  <tr><td class="field">Request Path</td><td class="value">{html.escape(path)}</td></tr>
</table>
<h2>Payload</h2>
<pre style="background:#f5f5f5; padding:10px; border:1px solid #ddd; font-size:10pt; white-space:pre-wrap; word-break:break-all;">{html.escape(payload or 'N/A')}</pre>
<div class="footer">Generated by Honeypot Project | {html.escape(ts)}</div>
</body>
</html>'''

    @staticmethod
    def to_splunk(data: dict) -> str:
        """Convert attack data to Splunk-friendly JSON format.

        Args:
            data: Attack data dictionary.

        Returns:
            A JSON string with Splunk-compatible fields.
        """
        splunk_event = {
            'time': data.get('timestamp', datetime.now(timezone.utc).isoformat()),
            'source': f"honeypot:{data.get('service', 'unknown')}",
            'sourcetype': 'honeypot:attack',
            'host': 'honeypot-sensor',
            'index': 'honeypot',
            'event': {
                'attack_id': data.get('id', ''),
                'service': data.get('service', ''),
                'src_ip': data.get('src_ip', ''),
                'src_port': data.get('src_port', 0),
                'username': data.get('username', ''),
                'payload': (data.get('payload', '') or '')[:500],
                'request_path': data.get('request_path', ''),
                'user_agent': data.get('user_agent', ''),
                'severity': 'medium',
            },
        }
        return json.dumps(splunk_event, indent=2)

    @staticmethod
    def to_csve(attacks: List[dict], iocs: List[dict]) -> str:
        """Generate CSV enriched with IOC data.

        Args:
            attacks: List of attack dictionaries.
            iocs: List of IOC dictionaries.

        Returns:
            A CSV string with attack and IOC columns.
        """
        output = io.StringIO()
        fieldnames = ['timestamp', 'service', 'src_ip', 'username', 'payload',
                       'ioc_type', 'ioc_value', 'ioc_severity']
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        ioc_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for ioc in iocs:
            val = ioc.get('value', '')
            ioc_map[val].append(ioc)

        for a in attacks:
            a_payload = a.get('payload', '')
            matched = False
            for ioc_val, ioc_list in ioc_map.items():
                if ioc_val and a_payload and ioc_val in a_payload:
                    for ioc in ioc_list:
                        writer.writerow({
                            'timestamp': a.get('timestamp', ''),
                            'service': a.get('service', ''),
                            'src_ip': a.get('src_ip', ''),
                            'username': a.get('username', ''),
                            'payload': a_payload[:200],
                            'ioc_type': ioc.get('ioc_type', ''),
                            'ioc_value': ioc_val,
                            'ioc_severity': ioc.get('severity', ''),
                        })
                        matched = True
            if not matched:
                writer.writerow({
                    'timestamp': a.get('timestamp', ''),
                    'service': a.get('service', ''),
                    'src_ip': a.get('src_ip', ''),
                    'username': a.get('username', ''),
                    'payload': a_payload[:200],
                })

        return output.getvalue()

    @staticmethod
    def export_all(data: dict, base_filename: str = 'report') -> Dict[str, str]:
        """Generate all supported export formats for the given data.

        Args:
            data: Attack data dictionary.
            base_filename: Prefix for format keys.

        Returns:
            A dict mapping format names to formatted strings.
        """
        attacks = [data]
        iocs: List[Dict[str, Any]] = []
        try:
            from honeypot.ioc_geo import IOCExtractor
            iocs = IOCExtractor().extract_all(data)
        except ImportError:
            pass

        return {
            f'{base_filename}.json': ExportFormats.to_json(attacks),
            f'{base_filename}.csv': ExportFormats.to_csv(attacks),
            f'{base_filename}.stix.json': ExportFormats.to_stix(data),
            f'{base_filename}.openioc.xml': ExportFormats.to_openioc(data),
            f'{base_filename}.yar': ExportFormats.to_yara(data),
            f'{base_filename}.html': ExportFormats.to_pdf(data),
            f'{base_filename}.splunk.json': ExportFormats.to_splunk(data),
            f'{base_filename}.ioc.csv': ExportFormats.to_csve(attacks, iocs),
        }


class AnalyticsEngine:
    """Compute security analytics and detect attack patterns.

    Provides time-series trends, service breakdowns, top attacker lists,
    geographic distribution, risk scoring, and search functionality.
    """

    def __init__(self, db: Any) -> None:
        self._db = db

    def get_attack_trends(self, days: int = 7) -> Dict[str, Any]:
        """Get daily and weekly attack count trends.

        Args:
            days: Number of days to look back.

        Returns:
            A dict with ``labels`` (date strings), ``daily_counts``,
            ``total``, and ``average_per_day``.
        """
        attacks = self._get_all_attacks()
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)

        daily: Counter = Counter()
        for a in attacks:
            ts = a.get('timestamp', '')
            try:
                dt = datetime.fromisoformat(ts)
                if dt >= cutoff:
                    daily[dt.strftime('%Y-%m-%d')] += 1
            except (ValueError, TypeError):
                continue

        if not daily:
            return {'labels': [], 'daily_counts': [], 'total': 0, 'average_per_day': 0.0}

        sorted_days = sorted(daily.keys())
        return {
            'labels': sorted_days,
            'daily_counts': [daily[d] for d in sorted_days],
            'total': sum(daily.values()),
            'average_per_day': round(sum(daily.values()) / max(len(sorted_days), 1), 1),
        }

    def get_service_breakdown(self) -> Dict[str, Any]:
        """Get attack counts and percentages per service.

        Returns:
            A dict with ``services`` (list of names), ``counts``,
            ``percentages``, and ``total``.
        """
        attacks = self._get_all_attacks()
        counter: Counter = Counter()
        for a in attacks:
            counter[a.get('service', 'unknown')] += 1

        total = sum(counter.values()) or 1
        services = list(counter.keys())
        return {
            'services': services,
            'counts': [counter[s] for s in services],
            'percentages': [round(counter[s] / total * 100, 1) for s in services],
            'total': sum(counter.values()),
        }

    def get_top_attackers(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Get the top attacking IP addresses with statistics.

        Args:
            limit: Maximum number of attackers to return.

        Returns:
            A list of dicts with ``ip``, ``count``, ``last_seen``,
            ``services``, and ``threat_score``.
        """
        attacks = self._get_all_attacks()
        by_ip: Dict[str, Dict[str, Any]] = {}

        for a in attacks:
            ip = a.get('src_ip', 'unknown')
            if ip not in by_ip:
                by_ip[ip] = {'ip': ip, 'count': 0, 'last_seen': '', 'services': set()}
            by_ip[ip]['count'] += 1
            ts = a.get('timestamp', '')
            if ts > by_ip[ip]['last_seen']:
                by_ip[ip]['last_seen'] = ts
            svc = a.get('service', '')
            if svc:
                by_ip[ip]['services'].add(svc)

        sorted_ips = sorted(by_ip.values(), key=lambda x: x['count'], reverse=True)[:limit]
        result: List[Dict[str, Any]] = []
        for item in sorted_ips:
            result.append({
                'ip': item['ip'],
                'count': item['count'],
                'last_seen': item['last_seen'],
                'services': list(item['services']),
                'threat_score': min(100, item['count'] * 5),
            })
        return result

    def get_attack_patterns(self) -> Dict[str, Any]:
        """Detect patterns in attack data.

        Analyzes hourly distribution, source-based clustering,
        and payload similarity.

        Returns:
            A dict with ``hourly_distribution``, ``source_patterns``,
            and ``payload_patterns``.
        """
        attacks = self._get_all_attacks()
        hourly: Counter = Counter()
        by_ip: Dict[str, List[str]] = defaultdict(list)
        payload_samples: List[str] = []

        for a in attacks:
            ts = a.get('timestamp', '')
            try:
                dt = datetime.fromisoformat(ts)
                hourly[dt.hour] += 1
            except (ValueError, TypeError):
                continue
            ip = a.get('src_ip', 'unknown')
            by_ip[ip].append(a.get('service', ''))
            pl = a.get('payload', '')
            if pl and len(pl) > 5:
                payload_samples.append(pl[:100])

        multi_service_ips = [ip for ip, svcs in by_ip.items() if len(set(svcs)) >= 2]

        similar_payloads: List[str] = []
        seen: set = set()
        for i, p1 in enumerate(payload_samples):
            for p2 in payload_samples[i + 1:]:
                if p1 and p2 and p1[:20] == p2[:20] and p1 not in seen:
                    similar_payloads.append(p1[:80])
                    seen.add(p1)
                    break

        return {
            'hourly_distribution': [hourly.get(h, 0) for h in range(24)],
            'source_patterns': {
                'multi_service_attackers': len(multi_service_ips),
                'multi_service_ips': multi_service_ips[:20],
                'unique_sources': len(by_ip),
            },
            'payload_patterns': {
                'similar_payloads_found': len(similar_payloads),
                'samples': similar_payloads[:10],
                'total_unique_payloads': len(payload_samples),
            },
        }

    def get_geographic_distribution(self, geo_service: Any) -> Dict[str, Any]:
        """Get attack counts grouped by country using a GeoIP service.

        Args:
            geo_service: A GeoIPService instance.

        Returns:
            A dict with ``countries``, ``counts``, and ``total``.
        """
        attacks = self._get_all_attacks()
        counter: Counter = Counter()

        for a in attacks:
            ip = a.get('src_ip', '')
            if ip:
                try:
                    geo = geo_service.lookup(ip)
                    country = geo.get('country', 'Unknown')
                    counter[country] += 1
                except Exception:
                    counter['Unknown'] += 1

        if not counter:
            return {'countries': [], 'counts': [], 'total': 0}

        sorted_items = sorted(counter.items(), key=lambda x: x[1], reverse=True)
        return {
            'countries': [item[0] for item in sorted_items],
            'counts': [item[1] for item in sorted_items],
            'total': sum(counter.values()),
        }

    def get_threat_trends(self) -> Dict[str, Any]:
        """Analyze threat score trends over time.

        Returns:
            A dict with ``dates``, ``average_scores``, ``max_scores``,
            and ``trend_direction``.
        """
        attacks = self._get_all_attacks()
        daily_scores: Dict[str, List[int]] = defaultdict(list)

        for a in attacks:
            ts = a.get('timestamp', '')
            try:
                dt = datetime.fromisoformat(ts)
                date_key = dt.strftime('%Y-%m-%d')
                score = min(100, len(a.get('payload', '')) // 2)
                daily_scores[date_key].append(score)
            except (ValueError, TypeError):
                continue

        if not daily_scores:
            return {'dates': [], 'average_scores': [], 'max_scores': [], 'trend_direction': 'stable'}

        sorted_dates = sorted(daily_scores.keys())
        averages = [round(sum(daily_scores[d]) / len(daily_scores[d]), 1) for d in sorted_dates]
        maxes = [max(daily_scores[d]) for d in sorted_dates]

        trend = 'stable'
        if len(averages) >= 2:
            recent = sum(averages[-3:]) / 3 if len(averages) >= 3 else averages[-1]
            old = sum(averages[:3]) / 3 if len(averages) >= 3 else averages[0]
            if recent > old * 1.2:
                trend = 'increasing'
            elif recent < old * 0.8:
                trend = 'decreasing'

        return {
            'dates': sorted_dates,
            'average_scores': averages,
            'max_scores': maxes,
            'trend_direction': trend,
        }

    def get_risk_score(self) -> int:
        """Compute an overall system risk score from 0-100.

        Considers total attacks, diversity of sources, services
        targeted, and recency of activity.

        Returns:
            An integer risk score from 0 to 100.
        """
        attacks = self._get_all_attacks()
        total = len(attacks)
        if total == 0:
            return 0

        unique_ips = len(set(a.get('src_ip', '') for a in attacks))
        unique_services = len(set(a.get('service', '') for a in attacks))

        recent = 0
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        for a in attacks:
            ts = a.get('timestamp', '')
            try:
                if datetime.fromisoformat(ts) >= cutoff:
                    recent += 1
            except (ValueError, TypeError):
                continue

        score = 0
        score += min(30, total // 10)
        score += min(25, unique_ips * 3)
        score += min(20, unique_services * 5)
        score += min(25, recent * 5)

        return min(100, score)

    def get_peak_attack_times(self) -> List[Dict[str, Any]]:
        """Identify peak attack hours based on historical data.

        Returns:
            A list of dicts with ``hour``, ``count``, and ``percentage``,
            sorted by count descending.
        """
        attacks = self._get_all_attacks()
        hourly: Counter = Counter()

        for a in attacks:
            ts = a.get('timestamp', '')
            try:
                dt = datetime.fromisoformat(ts)
                hourly[dt.hour] += 1
            except (ValueError, TypeError):
                continue

        total = sum(hourly.values()) or 1
        peaks = [{'hour': h, 'count': c, 'percentage': round(c / total * 100, 1)} for h, c in hourly.most_common()]
        return peaks

    def get_slow_attack_patterns(self) -> Dict[str, Any]:
        """Detect low-and-slow attack patterns.

        Identifies attackers with low frequency over extended periods.

        Returns:
            A dict with ``suspicious_ips`` and ``analysis`` fields.
        """
        attacks = self._get_all_attacks()
        by_ip: Dict[str, List[str]] = defaultdict(list)

        for a in attacks:
            ip = a.get('src_ip', '')
            ts = a.get('timestamp', '')
            if ip and ts:
                by_ip[ip].append(ts)

        slow_attackers: List[Dict[str, Any]] = []
        for ip, timestamps in by_ip.items():
            if len(timestamps) < 3:
                continue
            try:
                parsed = sorted(datetime.fromisoformat(t) for t in timestamps)
            except (ValueError, TypeError):
                continue
            span = (parsed[-1] - parsed[0]).total_seconds()
            if span > 3600 and len(parsed) / max(span, 1) < 0.01:
                slow_attackers.append({
                    'ip': ip,
                    'attack_count': len(parsed),
                    'time_span_hours': round(span / 3600, 2),
                    'avg_interval_minutes': round(span / len(parsed) / 60, 1),
                })

        return {
            'suspicious_ips': slow_attackers[:20],
            'analysis': f'Found {len(slow_attackers)} potential slow-attack sources' if slow_attackers else 'No slow attack patterns detected',
        }

    def get_automation_stats(self) -> Dict[str, Any]:
        """Estimate the ratio of automated vs manual attacks.

        Uses payload characteristics, timing, and frequency heuristics.

        Returns:
            A dict with ``automated_count``, ``manual_count``,
            ``automation_ratio``, and ``details``.
        """
        attacks = self._get_all_attacks()
        automated = 0
        manual = 0
        reasons: List[str] = []

        for a in attacks:
            payload = (a.get('payload', '') or '').lower()
            username = (a.get('username', '') or '').lower()

            is_automated = False
            if not payload and not username:
                automated += 1
                is_automated = True
            elif any(tool in payload for tool in ('nmap', 'sqlmap', 'hydra', 'medusa', 'masscan', 'nikto', 'gobuster', 'dirbuster', 'wpscan')):
                automated += 1
                is_automated = True
            elif re.search(r'(python|perl|ruby|bash)\s+-[ce]', payload):
                automated += 1
                is_automated = True
            elif re.search(r'(wget|curl)\s+[-a-zA-Z]+\s+https?://', payload):
                automated += 1
                is_automated = True

            if not is_automated:
                if username in ('admin', 'root', 'test'):
                    if len(payload) > 20:
                        manual += 1
                    else:
                        automated += 1
                else:
                    manual += 1

        total = automated + manual or 1
        return {
            'automated_count': automated,
            'manual_count': manual,
            'automation_ratio': round(automated / total, 2),
            'details': {
                'total_analyzed': total,
                'automation_percentage': f'{round(automated / total * 100, 1)}%',
                'heuristics': ['Empty payloads', 'Scanner tool signatures', 'Script execution patterns', 'Automated download tools'],
            },
        }

    def get_intelligence_summary(self) -> Dict[str, Any]:
        """Generate a comprehensive intelligence summary.

        Combines all analytics into a single summary dict.

        Returns:
            A dict with all key analytics metrics.
        """
        trends = self.get_attack_trends(7)
        services = self.get_service_breakdown()
        top_attackers = self.get_top_attackers(10)
        patterns = self.get_attack_patterns()
        risk = self.get_risk_score()
        peaks = self.get_peak_attack_times()
        slow = self.get_slow_attack_patterns()
        automation = self.get_automation_stats()
        threat_trends = self.get_threat_trends()

        return {
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'overview': {
                'total_attacks': trends.get('total', 0),
                'average_daily': trends.get('average_per_day', 0),
                'risk_score': risk,
                'trend_direction': threat_trends.get('trend_direction', 'stable'),
            },
            'trends': trends,
            'service_breakdown': services,
            'top_attackers': top_attackers,
            'attack_patterns': patterns,
            'threat_trends': threat_trends,
            'peak_times': peaks[:5],
            'slow_attack_patterns': slow,
            'automation_stats': automation,
            'recommendations': self._generate_analytics_recommendations(risk, services, top_attackers),
        }

    def get_search_results(self, query: str, filters: Optional[dict] = None) -> Dict[str, Any]:
        """Search and filter attack records with pagination.

        Supports searching by IP, username, command, path, date range,
        service, and payload content with fuzzy matching.

        Args:
            query: The search query string.
            filters: Optional dict with keys like ``ip``, ``username``,
                ``service``, ``date_from``, ``date_to``, ``page`` (default 1),
                ``per_page`` (default 50).

        Returns:
            A dict with ``results``, ``total``, ``page``, ``per_page``,
            and ``total_pages``.
        """
        filters = filters or {}
        attacks = self._get_all_attacks()
        query_lower = query.lower().strip()

        page = int(filters.get('page', 1))
        per_page = int(filters.get('per_page', 50))

        filtered: List[Dict[str, Any]] = []
        for a in attacks:
            match = True

            if query_lower:
                match = False
                search_fields = [
                    str(a.get('src_ip', '')),
                    str(a.get('username', '')),
                    str(a.get('payload', '')),
                    str(a.get('request_path', '')),
                    str(a.get('service', '')),
                    str(a.get('user_agent', '')),
                    str(a.get('raw_data', '')),
                ]
                for field in search_fields:
                    if query_lower in field.lower():
                        match = True
                        break
                    if query_lower in field.lower()[:3]:
                        match = True

            if match and 'ip' in filters:
                match = filters['ip'].lower() in (a.get('src_ip', '')).lower()
            if match and 'username' in filters:
                match = filters['username'].lower() in (a.get('username', '')).lower()
            if match and 'service' in filters:
                match = filters['service'].lower() == (a.get('service', '')).lower()
            if match and 'date_from' in filters:
                try:
                    match = (a.get('timestamp', '') >= filters['date_from'])
                except Exception:
                    match = False
            if match and 'date_to' in filters:
                try:
                    match = (a.get('timestamp', '') <= filters['date_to'])
                except Exception:
                    match = False

            if match:
                filtered.append(a)

        total = len(filtered)
        total_pages = max(1, (total + per_page - 1) // per_page)
        start = (page - 1) * per_page
        end = start + per_page
        page_results = filtered[start:end]

        return {
            'results': page_results,
            'total': total,
            'page': page,
            'per_page': per_page,
            'total_pages': total_pages,
        }

    def _get_all_attacks(self) -> List[Dict[str, Any]]:
        try:
            return self._db.get_recent_attacks(100000)
        except Exception:
            return []

    @staticmethod
    def _generate_analytics_recommendations(risk_score: int, services: dict, top_attackers: List[dict]) -> List[str]:
        recs: List[str] = []
        if risk_score >= 70:
            recs.append('CRITICAL: Immediate action required. Risk score is very high.')
        elif risk_score >= 40:
            recs.append('WARNING: Elevated risk level. Review security controls.')
        else:
            recs.append('INFO: Risk level is acceptable. Continue monitoring.')

        svc_list = services.get('services', [])
        if 'SSH' in svc_list or 'TELNET' in svc_list:
            recs.append('Review remote access policies. Consider rate limiting on authentication.')
        if 'HTTP' in svc_list or 'HTTPS' in svc_list:
            recs.append('Web application firewall (WAF) review recommended.')

        if top_attackers:
            top_ip = top_attackers[0].get('ip', '')
            recs.append(f'Block or investigate top attacker IP: {top_ip}')

        return recs


class TimelineBuilder:
    """Build and visualize chronological timelines of attack events.

    Supports per-attack, per-session, daily, and campaign timelines
    with HTML visualization and adjacent event clustering.
    """

    def __init__(self, db: Any) -> None:
        self._db = db

    def build_timeline(self, attack_id: int) -> List[Dict[str, Any]]:
        """Build a chronological timeline for a single attack.

        Args:
            attack_id: The database ID of the attack record.

        Returns:
            A list of event dicts sorted by timestamp.
        """
        attack = None
        try:
            attacks = self._db.get_recent_attacks(1000)
            for a in attacks:
                if a.get('id') == attack_id:
                    attack = a
                    break
        except Exception:
            pass

        if not attack:
            return []

        events: List[Dict[str, Any]] = []
        base_ts = attack.get('timestamp', datetime.now(timezone.utc).isoformat())

        events.append({
            'timestamp': base_ts,
            'event': 'connection_initiated',
            'type': 'network',
            'detail': f"Connection from {attack.get('src_ip', '?')}:{attack.get('src_port', '?')} to {attack.get('service', '?')}",
        })

        username = attack.get('username', '')
        if username:
            events.append({
                'timestamp': base_ts,
                'event': 'login_attempt',
                'type': 'authentication',
                'detail': f"Login attempt: {username}:{attack.get('password', '?')}",
            })

        payload = attack.get('payload', '')
        if payload:
            events.append({
                'timestamp': base_ts,
                'event': 'payload_received',
                'type': 'data',
                'detail': payload[:300],
            })

        path = attack.get('request_path', '')
        if path:
            events.append({
                'timestamp': base_ts,
                'event': 'request_received',
                'type': 'http',
                'detail': f"{attack.get('method', 'GET')} {path}",
            })

        ua = attack.get('user_agent', '')
        if ua:
            events.append({
                'timestamp': base_ts,
                'event': 'user_agent',
                'type': 'fingerprint',
                'detail': ua[:200],
            })

        events.sort(key=lambda e: e['timestamp'])
        return events

    def build_session_timeline(self, session_id: str) -> List[Dict[str, Any]]:
        """Build a timeline for an entire session.

        Args:
            session_id: The session identifier.

        Returns:
            A list of all events across attacks in the session,
            sorted chronologically.
        """
        session_attacks: List[Dict[str, Any]] = []
        try:
            attacks = self._db.get_recent_attacks(10000)
            for a in attacks:
                if a.get('session_id') == session_id:
                    session_attacks.append(a)
        except Exception:
            pass

        all_events: List[Dict[str, Any]] = []
        for a in session_attacks:
            all_events.extend(self.build_timeline(a.get('id', 0)))

        all_events.sort(key=lambda e: e['timestamp'])
        return all_events

    def build_daily_timeline(self, date: str) -> List[Dict[str, Any]]:
        """Build a timeline for all events on a given date.

        Args:
            date: Date string in 'YYYY-MM-DD' format.

        Returns:
            A list of events from that day, sorted chronologically.
        """
        all_events: List[Dict[str, Any]] = []
        try:
            attacks = self._db.get_recent_attacks(100000)
            for a in attacks:
                ts = a.get('timestamp', '')
                if ts.startswith(date):
                    all_events.extend(self.build_timeline(a.get('id', 0)))
        except Exception:
            pass

        all_events.sort(key=lambda e: e['timestamp'])
        return all_events

    def build_campaign_timeline(self, campaign_attacks: List[dict]) -> List[Dict[str, Any]]:
        """Build a timeline from a list of campaign-related attacks.

        Args:
            campaign_attacks: List of attack dictionaries belonging
                to a campaign.

        Returns:
            A chronological event list.
        """
        all_events: List[Dict[str, Any]] = []
        for a in campaign_attacks:
            aid = a.get('id', 0)
            if aid:
                all_events.extend(self.build_timeline(aid))
            else:
                ts = a.get('timestamp', datetime.now(timezone.utc).isoformat())
                all_events.append({
                    'timestamp': ts,
                    'event': 'campaign_attack',
                    'type': 'campaign',
                    'detail': f"Attack from {a.get('src_ip', '?')} on {a.get('service', '?')}",
                })

        all_events.sort(key=lambda e: e['timestamp'])
        return all_events

    @staticmethod
    def to_html(timeline: List[dict]) -> str:
        """Generate a vertical timeline HTML visualization.

        Args:
            timeline: A list of event dicts with ``timestamp``,
                ``event``, ``type``, and ``detail`` keys.

        Returns:
            An HTML string with embedded CSS for a vertical timeline.
        """
        if not timeline:
            return '<div style="color:#558855; padding:20px;">No timeline events to display.</div>'

        items_html = ''
        for i, evt in enumerate(timeline):
            ts = html.escape(evt.get('timestamp', ''))
            event_type = html.escape(evt.get('type', 'generic'))
            event_name = html.escape(evt.get('event', ''))
            detail = html.escape(evt.get('detail', ''))[:200]

            dot_color = {
                'network': '#33ff33', 'authentication': '#ff9933',
                'data': '#ff3333', 'http': '#3399ff',
                'fingerprint': '#cc66ff', 'campaign': '#ff66aa',
            }.get(event_type, '#558855')

            side = 'left' if i % 2 == 0 else 'right'
            items_html += f'''
    <div class="timeline-item {side}">
      <div class="timeline-dot" style="background:{dot_color};"></div>
      <div class="timeline-content">
        <div class="timeline-time">{ts}</div>
        <div class="timeline-type">{event_type}</div>
        <div class="timeline-title">{event_name}</div>
        <div class="timeline-detail">{detail}</div>
      </div>
    </div>'''

        return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Timeline Visualization</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ background: #0a0e0a; color: #c0c8c0; font-family: 'Segoe UI', Arial, sans-serif; padding: 30px; }}
  .timeline-container {{ max-width: 1000px; margin: 0 auto; position: relative; padding: 20px 0; }}
  .timeline-container::before {{ content: ''; position: absolute; top: 0; bottom: 0; left: 50%; width: 2px; background: #1a3a1a; transform: translateX(-50%); }}
  .timeline-item {{ padding: 10px 20px; position: relative; width: 50%; clear: both; }}
  .timeline-item.left {{ float: left; text-align: right; padding-right: 40px; }}
  .timeline-item.right {{ float: right; text-align: left; padding-left: 40px; }}
  .timeline-dot {{ position: absolute; top: 16px; width: 12px; height: 12px; border-radius: 50%; z-index: 2; }}
  .timeline-item.left .timeline-dot {{ right: -6px; }}
  .timeline-item.right .timeline-dot {{ left: -6px; }}
  .timeline-content {{ background: #0f140f; border: 1px solid #1a2a1a; border-radius: 6px; padding: 12px; display: inline-block; max-width: 100%; }}
  .timeline-time {{ color: #558855; font-size: 11px; font-family: 'Courier New', monospace; }}
  .timeline-type {{ color: #33ff33; font-size: 10px; text-transform: uppercase; letter-spacing: 1px; margin-top: 2px; }}
  .timeline-title {{ color: #c0d0c0; font-size: 14px; font-weight: bold; margin-top: 4px; }}
  .timeline-detail {{ color: #889888; font-size: 12px; margin-top: 4px; font-family: 'Courier New', monospace; word-break: break-all; }}
  .timeline-footer {{ clear: both; text-align: center; color: #335533; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<div class="timeline-container">
  <h2 style="text-align:center;color:#33ff33;margin-bottom:20px;">Attack Timeline</h2>
  {items_html}
  <div class="timeline-footer">{len(timeline)} events</div>
</div>
</body>
</html>'''

    @staticmethod
    def find_adjacent_events(timeline: List[dict], threshold_seconds: int) -> List[List[Dict[str, Any]]]:
        """Cluster events that occur within a time threshold of each other.

        Args:
            timeline: A list of event dicts with ``timestamp`` keys.
            threshold_seconds: Maximum gap in seconds to consider
                events as adjacent.

        Returns:
            A list of clusters, each containing event dicts.
        """
        if not timeline:
            return []

        sorted_events = sorted(timeline, key=lambda e: e.get('timestamp', ''))

        clusters: List[List[Dict[str, Any]]] = []
        current_cluster: List[Dict[str, Any]] = [sorted_events[0]]

        for i in range(1, len(sorted_events)):
            try:
                prev_ts = datetime.fromisoformat(sorted_events[i - 1]['timestamp'])
                curr_ts = datetime.fromisoformat(sorted_events[i]['timestamp'])
                diff = abs((curr_ts - prev_ts).total_seconds())
            except (ValueError, TypeError, KeyError):
                diff = float('inf')

            if diff <= threshold_seconds:
                current_cluster.append(sorted_events[i])
            else:
                clusters.append(current_cluster)
                current_cluster = [sorted_events[i]]

        if current_cluster:
            clusters.append(current_cluster)

        return clusters

    @staticmethod
    def get_timeline_stats(timeline: List[dict]) -> Dict[str, Any]:
        """Compute statistics about a timeline.

        Args:
            timeline: A list of event dicts.

        Returns:
            A dict with ``total_events``, ``duration_seconds``,
            ``event_types``, and ``events_per_minute``.
        """
        if not timeline:
            return {'total_events': 0, 'duration_seconds': 0, 'event_types': {}, 'events_per_minute': 0}

        sorted_events = sorted(timeline, key=lambda e: e.get('timestamp', ''))
        type_counter: Counter = Counter()

        for evt in sorted_events:
            type_counter[evt.get('type', 'unknown')] += 1

        duration = 0.0
        try:
            first = datetime.fromisoformat(sorted_events[0]['timestamp'])
            last = datetime.fromisoformat(sorted_events[-1]['timestamp'])
            duration = (last - first).total_seconds()
        except (ValueError, TypeError, KeyError):
            pass

        epm = (len(sorted_events) / max(duration / 60, 0.01)) if duration > 0 else 0

        return {
            'total_events': len(sorted_events),
            'duration_seconds': round(duration, 1),
            'event_types': dict(type_counter),
            'events_per_minute': round(epm, 2),
        }


def _xml_escape(text: str) -> str:
    """Escape special XML characters.

    Args:
        text: Input string.

    Returns:
        XML-escaped string.
    """
    return (
        text.replace('&', '&amp;')
        .replace('<', '&lt;')
        .replace('>', '&gt;')
        .replace('"', '&quot;')
        .replace("'", '&apos;')
    )
