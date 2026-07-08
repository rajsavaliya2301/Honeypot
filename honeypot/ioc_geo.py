from __future__ import annotations

import hashlib
import math
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


class IOCExtractor:
    """Extract Indicators of Compromise from various data sources.

    Supports IP addresses, domains, URLs, email addresses, file hashes,
    file paths, registry keys, CVE IDs, and base64-encoded strings.
    Provides conversion to STIX, OpenIOC, and YARA rule formats.
    """

    _IPV4_RE = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}'
        r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b'
    )
    _IPV6_RE = re.compile(
        r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,7}:|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}\b|'
        r'\b(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}\b|'
        r'\b[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}\b|'
        r'\b:(?::[0-9a-fA-F]{1,4}){1,7}\b'
    )
    _DOMAIN_RE = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        r'(?:com|net|org|gov|edu|mil|int|info|biz|name|pro|'
        r'aero|coop|museum|mobi|travel|xxx|tel|asia|'
        r'uk|de|jp|cn|ru|br|in|nl|fr|au|ch|se|no|dk|fi|pl|be|at|'
        r'it|es|pt|gr|ie|nz|sg|hk|kr|tw|th|my|ph|id|vn|za|eg|'
        r'ar|cl|co|mx|us|ca|xyz|top|club|online|site|live|tech)\b'
    )
    _URL_RE = re.compile(
        r'\b(?:https?|ftp|sftp|ldap|file|smb)://'
        r'(?:[^\s/:@]+(?::[^\s/:@]+)?@)?'
        r'(?:[a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}'
        r'(?::\d{1,5})?'
        r'(?:/[^\s?#]*)?'
        r'(?:\?[^\s#]*)?'
        r'(?:#[^\s]*)?'
    )
    _EMAIL_RE = re.compile(
        r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'
    )
    _MD5_RE = re.compile(r'\b[0-9a-fA-F]{32}\b')
    _SHA1_RE = re.compile(r'\b[0-9a-fA-F]{40}\b')
    _SHA256_RE = re.compile(r'\b[0-9a-fA-F]{64}\b')
    _FILEPATH_RE = re.compile(
        r'(?:/[a-zA-Z0-9_./-]+|'
        r'[a-zA-Z]:\\(?:[a-zA-Z0-9_ .\\-]+)?)'
    )
    _REGKEY_RE = re.compile(
        r'(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|'
        r'HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|'
        r'HKEY_CURRENT_CONFIG)\\[a-zA-Z0-9_ .\\-]+'
    )
    _CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)
    _BASE64_RE = re.compile(
        r'\b(?:[A-Za-z0-9+/]{20,}(?:[A-Za-z0-9+/]{4})*'
        r'(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)\b'
    )

    # Mapping of tools to their argument positions for command extraction
    _TOOL_IP_FLAGS = {
        'ping', 'ssh', 'nc', 'ncat', 'telnet', 'traceroute', 'tracert',
    }
    _TOOL_URL_PROGRAMS = {'wget', 'curl', 'fetch'}
    _TOOL_FILE_PROGRAMS = {'cat', 'rm', 'chmod', 'chown', 'mv', 'cp', 'nano', 'vim', 'echo'}

    def __init__(self) -> None:
        self._counts: Dict[str, int] = {
            'ipv4': 0, 'ipv6': 0, 'domain': 0, 'url': 0, 'email': 0,
            'md5': 0, 'sha1': 0, 'sha256': 0, 'filepath': 0,
            'registry_key': 0, 'cve': 0, 'base64': 0,
        }

    def extract_from_text(self, text: str) -> List[Dict[str, Any]]:
        """Extract all IOCs from a free-text string.

        Args:
            text: The input text to scan.

        Returns:
            A list of IOC dicts, each with ``ioc_type``, ``value``,
            ``severity``, and ``context`` keys.
        """
        results: List[Dict[str, Any]] = []
        seen: set = set()
        for pattern, ioc_type, regex in [
            ('ipv4', 'ipv4', self._IPV4_RE),
            ('ipv6', 'ipv6', self._IPV6_RE),
            ('domain', 'domain', self._DOMAIN_RE),
            ('url', 'url', self._URL_RE),
            ('email', 'email', self._EMAIL_RE),
            ('md5', 'md5', self._MD5_RE),
            ('sha1', 'sha1', self._SHA1_RE),
            ('sha256', 'sha256', self._SHA256_RE),
            ('filepath', 'filepath', self._FILEPATH_RE),
            ('registry_key', 'registry_key', self._REGKEY_RE),
            ('cve', 'cve', self._CVE_RE),
            ('base64', 'base64', self._BASE64_RE),
        ]:
            for match in regex.finditer(text):
                val = match.group(0)
                if len(val) > 200:
                    continue
                dedup_key = f'{ioc_type}::{val}'
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                self._counts[ioc_type] += 1
                start = max(0, match.start() - 40)
                end = min(len(text), match.end() + 40)
                context = text[start:end].strip()
                results.append({
                    'ioc_type': ioc_type,
                    'value': val,
                    'severity': self.get_severity(ioc_type, val),
                    'context': context,
                })
        return results

    def extract_from_command(self, command: str) -> List[Dict[str, Any]]:
        """Extract IOCs from a shell command string.

        Inspects command arguments for IPs (ping, ssh, nc), URLs
        (wget, curl), file paths, and other indicators.

        Args:
            command: The shell command string.

        Returns:
            A list of IOC dicts.
        """
        results: List[Dict[str, Any]] = []
        parts = command.strip().split()
        if not parts:
            return results
        program = parts[0].lower()
        args = parts[1:] if len(parts) > 1 else []

        seen: set = set()

        for arg in args:
            for ioc_type, regex in [
                ('ipv4', self._IPV4_RE), ('ipv6', self._IPV6_RE),
                ('domain', self._DOMAIN_RE), ('url', self._URL_RE),
            ]:
                if regex.match(arg):
                    key = f'{ioc_type}::{arg}'
                    if key not in seen:
                        seen.add(key)
                        if ioc_type not in ('ipv4', 'ipv6') or program in self._TOOL_IP_FLAGS:
                            self._counts[ioc_type] += 1
                            results.append({
                                'ioc_type': ioc_type,
                                'value': arg,
                                'severity': self.get_severity(ioc_type, arg),
                                'context': command,
                            })

            if self._FILEPATH_RE.fullmatch(arg) and program in self._TOOL_FILE_PROGRAMS:
                key = f'filepath::{arg}'
                if key not in seen:
                    seen.add(key)
                    self._counts['filepath'] += 1
                    results.append({
                        'ioc_type': 'filepath',
                        'value': arg,
                        'severity': self.get_severity('filepath', arg),
                        'context': command,
                    })

            if self._EMAIL_RE.match(arg):
                key = f'email::{arg}'
                if key not in seen:
                    seen.add(key)
                    self._counts['email'] += 1
                    results.append({
                        'ioc_type': 'email',
                        'value': arg,
                        'severity': self.get_severity('email', arg),
                        'context': command,
                    })

        return results

    def extract_from_http(self, method: str, path: str, data: str = '') -> List[Dict[str, Any]]:
        """Extract IOCs from an HTTP request.

        Analyzes the method, request path, and body for indicators.

        Args:
            method: HTTP method (GET, POST, etc.).
            path: The request path.
            data: Optional request body.

        Returns:
            A list of IOC dicts.
        """
        results: List[Dict[str, Any]] = []
        results.extend(self.extract_from_text(path))
        results.extend(self.extract_from_text(data))
        if method.upper() in ('POST', 'PUT', 'PATCH') and data:
            self._counts['filepath'] += 1
            results.append({
                'ioc_type': 'filepath',
                'value': path,
                'severity': self.get_severity('filepath', path),
                'context': f'{method} {path}',
            })
        return results

    def extract_from_login(self, username: str, password: str) -> List[Dict[str, Any]]:
        """Extract IOCs from login credentials.

        Args:
            username: The attempted username.
            password: The attempted password.

        Returns:
            A list of IOC dicts.
        """
        results: List[Dict[str, Any]] = []
        seen: set = set()
        for val, label in [(username, 'username'), (password, 'password')]:
            for match in self._IPV4_RE.finditer(val):
                ip = match.group(0)
                key = f'ipv4::{ip}'
                if key not in seen:
                    seen.add(key)
                    self._counts['ipv4'] += 1
                    results.append({
                        'ioc_type': 'ipv4',
                        'value': ip,
                        'severity': 'high',
                        'context': f'{label}={val}',
                    })
        self._counts['domain'] += 1
        results.append({
            'ioc_type': 'domain',
            'value': username,
            'severity': self.get_severity('domain', username),
            'context': f'login:{username}:{password}',
        })
        return results

    def extract_all(self, data: dict) -> List[Dict[str, Any]]:
        """Extract IOCs from all relevant fields in a data dict.

        Iterates over keys like ``payload``, ``request_path``,
        ``username``, ``password``, ``raw_data``, ``user_agent``, and
        ``command`` to extract comprehensive IOCs.

        Args:
            data: Dictionary containing attack event data.

        Returns:
            A combined deduplicated list of IOC dicts.
        """
        results: List[Dict[str, Any]] = []
        text_fields = ['payload', 'request_path', 'raw_data', 'user_agent']
        login_fields = ['username', 'password']

        text_parts = []
        for key in text_fields:
            val = data.get(key, '')
            if val:
                text_parts.append(val)

        command = data.get('command', data.get('payload', ''))
        if command:
            results.extend(self.extract_from_command(command))

        http_method = data.get('method', '')
        http_path = data.get('request_path', '')
        http_data = data.get('payload', '')
        if http_method and http_path:
            results.extend(self.extract_from_http(http_method, http_path, http_data))

        username = data.get('username', '')
        password = data.get('password', '')
        if username or password:
            results.extend(self.extract_from_login(username, password))

        for part in text_parts:
            if part and part not in text_parts[:text_parts.index(part)]:
                results.extend(self.extract_from_text(part))

        seen: set = set()
        deduped: List[Dict[str, Any]] = []
        for ioc in results:
            key = f"{ioc['ioc_type']}::{ioc['value']}"
            if key not in seen:
                seen.add(key)
                deduped.append(ioc)
        return deduped

    def get_ioc_count(self) -> Dict[str, int]:
        """Return the count of extracted IOCs by type.

        Returns:
            Dict mapping IOC type name to count.
        """
        return dict(self._counts)

    @staticmethod
    def get_severity(ioc_type: str, value: str) -> str:
        """Determine the severity level for a given IOC.

        Args:
            ioc_type: The type of indicator (e.g. 'ipv4', 'cve').
            value: The indicator value.

        Returns:
            Severity string: 'low', 'medium', 'high', or 'critical'.
        """
        critical_types = {'cve', 'sha256', 'sha1'}
        if ioc_type in critical_types:
            return 'critical'
        if ioc_type in ('email', 'filepath'):
            return 'medium'
        if ioc_type == 'ipv4':
            parts = value.split('.')
            if len(parts) == 4:
                first = int(parts[0])
                if first in (10, 127) or (first == 172 and 16 <= int(parts[1]) <= 31) or first == 192:
                    return 'low'
            return 'high'
        if ioc_type == 'domain':
            if value.endswith(('.onion', '.tor', '.i2p')):
                return 'critical'
            return 'medium'
        if ioc_type == 'url':
            return 'high'
        if ioc_type in ('md5',):
            return 'high'
        return 'medium'

    @staticmethod
    def to_stix(iocs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Convert a list of IOCs to STIX 2.1 pattern format.

        Args:
            iocs: List of IOC dicts from extraction methods.

        Returns:
            A list of STIX Indicator objects as dicts.
        """
        stix_objects: List[Dict[str, Any]] = []
        for ioc in iocs:
            ioc_type = ioc['ioc_type']
            value = ioc['value']
            pattern_map = {
                'ipv4': f"[ipv4-addr:value = '{value}']",
                'ipv6': f"[ipv6-addr:value = '{value}']",
                'domain': f"[domain-name:value = '{value}']",
                'url': f"[url:value = '{value}']",
                'email': f"[email-message:from = '{value}']",
                'md5': f"[file:hashes.MD5 = '{value}']",
                'sha1': f"[file:hashes.SHA-1 = '{value}']",
                'sha256': f"[file:hashes.SHA-256 = '{value}']",
                'filepath': f"[file:name = '{value}']",
                'cve': f"[vulnerability:name = '{value}']",
            }
            pattern = pattern_map.get(ioc_type, f"[observed-data:value = '{value}']")
            stix_objects.append({
                'type': 'indicator',
                'id': f"indicator--{uuid.uuid4().hex[:16]}",
                'created': datetime.now(timezone.utc).isoformat(),
                'modified': datetime.now(timezone.utc).isoformat(),
                'name': f"IOC {ioc_type}: {value}",
                'pattern': pattern,
                'pattern_type': 'stix',
                'valid_from': datetime.now(timezone.utc).isoformat(),
                'labels': [ioc_type, ioc['severity']],
            })
        return stix_objects

    @staticmethod
    def to_openioc(iocs: List[Dict[str, Any]]) -> str:
        """Convert IOCs to an OpenIOC-like XML format.

        Args:
            iocs: List of IOC dicts.

        Returns:
            An XML string in OpenIOC style.
        """
        lines = [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<ioc xmlns="http://schemas.mandiant.com/2010/ioc" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">',
            '  <short_description>Honeypot IOCs</short_description>',
            f'  <generated_at>{datetime.now(timezone.utc).isoformat()}</generated_at>',
            '  <definition>',
            '    <Indicator operator="OR" id="ioc-root">',
        ]
        for ioc in iocs:
            ioc_type = ioc['ioc_type']
            value = ioc['value']
            context = ioc.get('context', '')
            lines.append(
                f'      <IndicatorItem id="ind-{uuid.uuid4().hex[:8]}" '
                f'condition="is" preserve-case="false" '
                f'negate="false">'
            )
            lines.append(f'        <Context document="{ioc_type}" search="Value">{ioc_type}</Context>')
            lines.append(f'        <Content type="string">{_escape_xml(value)}</Content>')
            if context:
                lines.append(f'        <Comment>{_escape_xml(context[:100])}</Comment>')
            lines.append('      </IndicatorItem>')
        lines.extend([
            '    </Indicator>',
            '  </definition>',
            '</ioc>',
        ])
        return '\n'.join(lines)

    @staticmethod
    def to_yara_rule(iocs: List[Dict[str, Any]], rule_name: str = 'honeypot_ioc_rule') -> str:
        """Generate a YARA rule from a list of IOCs.

        Args:
            iocs: List of IOC dicts.
            rule_name: The YARA rule name.

        Returns:
            A YARA rule string.
        """
        strings: List[str] = []
        idx = 1
        for ioc in iocs:
            val = ioc['value']
            escaped = val.replace('\\', '\\\\').replace('"', '\\"')
            if len(escaped) > 2 and escaped not in ('..', './'):
                strings.append(f'        $s{idx} = "{escaped}" nocase')
                idx += 1

        if not strings:
            strings.append('        $s1 = ""')

        rule = [
            f'rule {rule_name}',
            '{',
            '    meta:',
            f'        description = "YARA rule generated from honeypot IOCs"',
            f'        generated = "{datetime.now(timezone.utc).isoformat()}"',
            f'        count = "{len(iocs)}"',
            '        author = "Honeypot Project"',
            '    strings:',
        ]
        rule.extend(strings)
        rule.extend([
            '    condition:',
            '        any of them',
            '}',
        ])
        return '\n'.join(rule)


class GeoIPService:
    """Simulated GeoIP lookup service with a built-in location database.

    Contains ~50 realistic IP-to-location mappings covering major countries.
    For IPs not in the database, generates plausible data based on IP ranges.
    """

    _LOCATIONS: List[Dict[str, Any]] = [
        {'ip': '1.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Los Angeles', 'lat': 34.0522, 'lon': -118.2437, 'isp': 'Cloudflare', 'asn': 13335, 'org': 'Cloudflare Inc', 'tz': 'America/Los_Angeles'},
        {'ip': '2.0.0.0', 'country': 'France', 'country_code': 'FR', 'city': 'Paris', 'lat': 48.8566, 'lon': 2.3522, 'isp': 'Orange', 'asn': 5511, 'org': 'Orange S.A.', 'tz': 'Europe/Paris'},
        {'ip': '3.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Ashburn', 'lat': 39.0438, 'lon': -77.4874, 'isp': 'Amazon AWS', 'asn': 16509, 'org': 'Amazon.com Inc', 'tz': 'America/New_York'},
        {'ip': '4.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Seattle', 'lat': 47.6062, 'lon': -122.3321, 'isp': 'Microsoft', 'asn': 8075, 'org': 'Microsoft Corporation', 'tz': 'America/Los_Angeles'},
        {'ip': '5.0.0.0', 'country': 'Germany', 'country_code': 'DE', 'city': 'Frankfurt', 'lat': 50.1109, 'lon': 8.6821, 'isp': 'Deutsche Telekom', 'asn': 3320, 'org': 'Deutsche Telekom AG', 'tz': 'Europe/Berlin'},
        {'ip': '8.8.8.8', 'country': 'United States', 'country_code': 'US', 'city': 'Mountain View', 'lat': 37.4220, 'lon': -122.0841, 'isp': 'Google', 'asn': 15169, 'org': 'Google LLC', 'tz': 'America/Los_Angeles'},
        {'ip': '13.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'San Francisco', 'lat': 37.7749, 'lon': -122.4194, 'isp': 'Akamai Technologies', 'asn': 16625, 'org': 'Akamai Technologies', 'tz': 'America/Los_Angeles'},
        {'ip': '23.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'New York', 'lat': 40.7128, 'lon': -74.0060, 'isp': 'DigitalOcean', 'asn': 14061, 'org': 'DigitalOcean LLC', 'tz': 'America/New_York'},
        {'ip': '31.0.0.0', 'country': 'United Kingdom', 'country_code': 'GB', 'city': 'London', 'lat': 51.5074, 'lon': -0.1278, 'isp': 'BT Group', 'asn': 2856, 'org': 'BT Group plc', 'tz': 'Europe/London'},
        {'ip': '34.0.0.0', 'country': 'Netherlands', 'country_code': 'NL', 'city': 'Amsterdam', 'lat': 52.3676, 'lon': 4.9041, 'isp': 'Google Cloud', 'asn': 15169, 'org': 'Google Cloud Platform', 'tz': 'Europe/Amsterdam'},
        {'ip': '37.0.0.0', 'country': 'Russia', 'country_code': 'RU', 'city': 'Moscow', 'lat': 55.7558, 'lon': 37.6173, 'isp': 'Yandex', 'asn': 200350, 'org': 'Yandex LLC', 'tz': 'Europe/Moscow'},
        {'ip': '41.0.0.0', 'country': 'South Africa', 'country_code': 'ZA', 'city': 'Johannesburg', 'lat': -26.2041, 'lon': 28.0473, 'isp': 'Telkom SA', 'asn': 5713, 'org': 'Telkom SA Ltd', 'tz': 'Africa/Johannesburg'},
        {'ip': '42.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Beijing', 'lat': 39.9042, 'lon': 116.4074, 'isp': 'China Telecom', 'asn': 4134, 'org': 'China Telecom', 'tz': 'Asia/Shanghai'},
        {'ip': '43.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Tokyo', 'lat': 35.6762, 'lon': 139.6503, 'isp': 'NTT Communications', 'asn': 4713, 'org': 'NTT Communications Corp', 'tz': 'Asia/Tokyo'},
        {'ip': '45.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Dallas', 'lat': 32.7767, 'lon': -96.7970, 'isp': 'Level 3 Communications', 'asn': 3356, 'org': 'Level 3 Communications', 'tz': 'America/Chicago'},
        {'ip': '46.0.0.0', 'country': 'Ukraine', 'country_code': 'UA', 'city': 'Kyiv', 'lat': 50.4501, 'lon': 30.5234, 'isp': 'Kyivstar', 'asn': 15895, 'org': 'Kyivstar PJSC', 'tz': 'Europe/Kyiv'},
        {'ip': '47.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'New York', 'lat': 40.7128, 'lon': -74.0060, 'isp': 'AT&T', 'asn': 7018, 'org': 'AT&T Services Inc', 'tz': 'America/New_York'},
        {'ip': '49.0.0.0', 'country': 'Singapore', 'country_code': 'SG', 'city': 'Singapore', 'lat': 1.3521, 'lon': 103.8198, 'isp': 'SingTel', 'asn': 3758, 'org': 'Singapore Telecommunications', 'tz': 'Asia/Singapore'},
        {'ip': '50.0.0.0', 'country': 'Canada', 'country_code': 'CA', 'city': 'Toronto', 'lat': 43.6532, 'lon': -79.3832, 'isp': 'Rogers Communications', 'asn': 812, 'org': 'Rogers Communications Inc', 'tz': 'America/Toronto'},
        {'ip': '51.0.0.0', 'country': 'United Kingdom', 'country_code': 'GB', 'city': 'Manchester', 'lat': 53.4808, 'lon': -2.2426, 'isp': 'Sky UK', 'asn': 5607, 'org': 'Sky UK Limited', 'tz': 'Europe/London'},
        {'ip': '54.0.0.0', 'country': 'Germany', 'country_code': 'DE', 'city': 'Berlin', 'lat': 52.5200, 'lon': 13.4050, 'isp': 'Amazon AWS', 'asn': 16509, 'org': 'Amazon Web Services', 'tz': 'Europe/Berlin'},
        {'ip': '58.0.0.0', 'country': 'South Korea', 'country_code': 'KR', 'city': 'Seoul', 'lat': 37.5665, 'lon': 126.9780, 'isp': 'KT Corporation', 'asn': 4766, 'org': 'KT Corporation', 'tz': 'Asia/Seoul'},
        {'ip': '61.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'Mumbai', 'lat': 19.0760, 'lon': 72.8777, 'isp': 'Tata Communications', 'asn': 4755, 'org': 'Tata Communications Ltd', 'tz': 'Asia/Kolkata'},
        {'ip': '62.0.0.0', 'country': 'Spain', 'country_code': 'ES', 'city': 'Madrid', 'lat': 40.4168, 'lon': -3.7038, 'isp': 'Telefonica', 'asn': 12956, 'org': 'Telefonica Spain', 'tz': 'Europe/Madrid'},
        {'ip': '64.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'San Jose', 'lat': 37.3382, 'lon': -121.8863, 'isp': 'Comcast', 'asn': 7922, 'org': 'Comcast Cable Communications', 'tz': 'America/Los_Angeles'},
        {'ip': '66.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Chicago', 'lat': 41.8781, 'lon': -87.6298, 'isp': 'Cogent Communications', 'asn': 174, 'org': 'Cogent Communications', 'tz': 'America/Chicago'},
        {'ip': '68.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Phoenix', 'lat': 33.4484, 'lon': -112.0740, 'isp': 'Cox Communications', 'asn': 22773, 'org': 'Cox Communications Inc', 'tz': 'America/Phoenix'},
        {'ip': '70.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Miami', 'lat': 25.7617, 'lon': -80.1918, 'isp': 'Spectrum', 'asn': 20115, 'org': 'Charter Communications', 'tz': 'America/New_York'},
        {'ip': '72.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Denver', 'lat': 39.7392, 'lon': -104.9903, 'isp': 'CenturyLink', 'asn': 209, 'org': 'CenturyLink Communications', 'tz': 'America/Denver'},
        {'ip': '77.0.0.0', 'country': 'Russia', 'country_code': 'RU', 'city': 'Saint Petersburg', 'lat': 59.9343, 'lon': 30.3351, 'isp': 'Rostelecom', 'asn': 12389, 'org': 'Rostelecom', 'tz': 'Europe/Moscow'},
        {'ip': '78.0.0.0', 'country': 'Italy', 'country_code': 'IT', 'city': 'Milan', 'lat': 45.4642, 'lon': 9.1900, 'isp': 'TIM', 'asn': 3269, 'org': 'Telecom Italia', 'tz': 'Europe/Rome'},
        {'ip': '79.0.0.0', 'country': 'Poland', 'country_code': 'PL', 'city': 'Warsaw', 'lat': 52.2297, 'lon': 21.0122, 'isp': 'Orange Poland', 'asn': 5617, 'org': 'Orange Polska S.A.', 'tz': 'Europe/Warsaw'},
        {'ip': '80.0.0.0', 'country': 'Netherlands', 'country_code': 'NL', 'city': 'Rotterdam', 'lat': 51.9244, 'lon': 4.4777, 'isp': 'KPN', 'asn': 1136, 'org': 'KPN B.V.', 'tz': 'Europe/Amsterdam'},
        {'ip': '81.0.0.0', 'country': 'Sweden', 'country_code': 'SE', 'city': 'Stockholm', 'lat': 59.3293, 'lon': 18.0686, 'isp': 'Telia', 'asn': 3301, 'org': 'Telia Company AB', 'tz': 'Europe/Stockholm'},
        {'ip': '82.0.0.0', 'country': 'Switzerland', 'country_code': 'CH', 'city': 'Zurich', 'lat': 47.3769, 'lon': 8.5417, 'isp': 'Swisscom', 'asn': 3303, 'org': 'Swisscom AG', 'tz': 'Europe/Zurich'},
        {'ip': '83.0.0.0', 'country': 'Norway', 'country_code': 'NO', 'city': 'Oslo', 'lat': 59.9139, 'lon': 10.7522, 'isp': 'Telenor', 'asn': 2119, 'org': 'Telenor Group', 'tz': 'Europe/Oslo'},
        {'ip': '84.0.0.0', 'country': 'Denmark', 'country_code': 'DK', 'city': 'Copenhagen', 'lat': 55.6761, 'lon': 12.5683, 'isp': 'TDC Group', 'asn': 3292, 'org': 'TDC A/S', 'tz': 'Europe/Copenhagen'},
        {'ip': '85.0.0.0', 'country': 'Czech Republic', 'country_code': 'CZ', 'city': 'Prague', 'lat': 50.0755, 'lon': 14.4378, 'isp': 'O2 Czech Republic', 'asn': 5610, 'org': 'O2 Czech Republic', 'tz': 'Europe/Prague'},
        {'ip': '86.0.0.0', 'country': 'Israel', 'country_code': 'IL', 'city': 'Tel Aviv', 'lat': 32.0853, 'lon': 34.7818, 'isp': 'Bezeq', 'asn': 8551, 'org': 'Bezeq International', 'tz': 'Asia/Jerusalem'},
        {'ip': '87.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Sao Paulo', 'lat': -23.5505, 'lon': -46.6333, 'isp': 'Telefonica Brazil', 'asn': 18881, 'org': 'Telefonica Brasil S.A.', 'tz': 'America/Sao_Paulo'},
        {'ip': '88.0.0.0', 'country': 'Turkey', 'country_code': 'TR', 'city': 'Istanbul', 'lat': 41.0082, 'lon': 28.9784, 'isp': 'Turk Telekom', 'asn': 9121, 'org': 'Turk Telekomunikasyon A.S.', 'tz': 'Europe/Istanbul'},
        {'ip': '89.0.0.0', 'country': 'Romania', 'country_code': 'RO', 'city': 'Bucharest', 'lat': 44.4268, 'lon': 26.1025, 'isp': 'RCS & RDS', 'asn': 8708, 'org': 'RCS & RDS S.A.', 'tz': 'Europe/Bucharest'},
        {'ip': '91.0.0.0', 'country': 'Finland', 'country_code': 'FI', 'city': 'Helsinki', 'lat': 60.1699, 'lon': 24.9384, 'isp': 'Elisa', 'asn': 719, 'org': 'Elisa Oyj', 'tz': 'Europe/Helsinki'},
        {'ip': '92.0.0.0', 'country': 'Indonesia', 'country_code': 'ID', 'city': 'Jakarta', 'lat': -6.2088, 'lon': 106.8456, 'isp': 'Telkom Indonesia', 'asn': 7713, 'org': 'Telkom Indonesia', 'tz': 'Asia/Jakarta'},
        {'ip': '93.0.0.0', 'country': 'Belgium', 'country_code': 'BE', 'city': 'Brussels', 'lat': 50.8503, 'lon': 4.3517, 'isp': 'Proximus', 'asn': 5432, 'org': 'Proximus SA', 'tz': 'Europe/Brussels'},
        {'ip': '94.0.0.0', 'country': 'Hong Kong', 'country_code': 'HK', 'city': 'Hong Kong', 'lat': 22.3193, 'lon': 114.1694, 'isp': 'PCCW', 'asn': 4760, 'org': 'PCCW Limited', 'tz': 'Asia/Hong_Kong'},
        {'ip': '95.0.0.0', 'country': 'Australia', 'country_code': 'AU', 'city': 'Sydney', 'lat': -33.8688, 'lon': 151.2093, 'isp': 'Telstra', 'asn': 1221, 'org': 'Telstra Corporation Ltd', 'tz': 'Australia/Sydney'},
        {'ip': '96.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Atlanta', 'lat': 33.7490, 'lon': -84.3880, 'isp': 'Verizon', 'asn': 701, 'org': 'Verizon Communications', 'tz': 'America/New_York'},
        {'ip': '98.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Houston', 'lat': 29.7604, 'lon': -95.3698, 'isp': 'T-Mobile', 'asn': 21928, 'org': 'T-Mobile USA', 'tz': 'America/Chicago'},
        {'ip': '103.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'Bangalore', 'lat': 12.9716, 'lon': 77.5946, 'isp': 'Airtel', 'asn': 9498, 'org': 'Bharti Airtel Ltd', 'tz': 'Asia/Kolkata'},
        {'ip': '104.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Los Angeles', 'lat': 34.0522, 'lon': -118.2437, 'isp': 'Cloudflare', 'asn': 13335, 'org': 'Cloudflare Inc', 'tz': 'America/Los_Angeles'},
        {'ip': '106.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Osaka', 'lat': 34.6937, 'lon': 135.5023, 'isp': 'KDDI', 'asn': 2516, 'org': 'KDDI Corporation', 'tz': 'Asia/Tokyo'},
        {'ip': '108.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Boston', 'lat': 42.3601, 'lon': -71.0589, 'isp': 'Verizon', 'asn': 701, 'org': 'Verizon Fios', 'tz': 'America/New_York'},
        {'ip': '109.0.0.0', 'country': 'United Kingdom', 'country_code': 'GB', 'city': 'Birmingham', 'lat': 52.4862, 'lon': -1.8904, 'isp': 'Vodafone UK', 'asn': 5378, 'org': 'Vodafone Limited', 'tz': 'Europe/London'},
        {'ip': '110.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Shanghai', 'lat': 31.2304, 'lon': 121.4737, 'isp': 'China Unicom', 'asn': 4837, 'org': 'China Unicom', 'tz': 'Asia/Shanghai'},
        {'ip': '111.0.0.0', 'country': 'South Korea', 'country_code': 'KR', 'city': 'Busan', 'lat': 35.1796, 'lon': 129.0756, 'isp': 'SK Broadband', 'asn': 9318, 'org': 'SK Broadband Co Ltd', 'tz': 'Asia/Seoul'},
        {'ip': '112.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Guangzhou', 'lat': 23.1291, 'lon': 113.2644, 'isp': 'China Mobile', 'asn': 9808, 'org': 'China Mobile Communications', 'tz': 'Asia/Shanghai'},
        {'ip': '113.0.0.0', 'country': 'Vietnam', 'country_code': 'VN', 'city': 'Ho Chi Minh City', 'lat': 10.8231, 'lon': 106.6297, 'isp': 'VNPT', 'asn': 45899, 'org': 'Vietnam Posts and Telecommunications', 'tz': 'Asia/Ho_Chi_Minh'},
        {'ip': '114.0.0.0', 'country': 'Thailand', 'country_code': 'TH', 'city': 'Bangkok', 'lat': 13.7563, 'lon': 100.5018, 'isp': 'True Internet', 'asn': 17552, 'org': 'True Internet Corporation', 'tz': 'Asia/Bangkok'},
        {'ip': '115.0.0.0', 'country': 'Philippines', 'country_code': 'PH', 'city': 'Manila', 'lat': 14.5995, 'lon': 120.9842, 'isp': 'PLDT', 'asn': 9299, 'org': 'Philippine Long Distance Telephone', 'tz': 'Asia/Manila'},
        {'ip': '116.0.0.0', 'country': 'Hong Kong', 'country_code': 'HK', 'city': 'Kowloon', 'lat': 22.3193, 'lon': 114.1694, 'isp': 'HKBN', 'asn': 9269, 'org': 'Hong Kong Broadband Network', 'tz': 'Asia/Hong_Kong'},
        {'ip': '117.0.0.0', 'country': 'Indonesia', 'country_code': 'ID', 'city': 'Surabaya', 'lat': -7.2575, 'lon': 112.7521, 'isp': 'Indosat', 'asn': 4761, 'org': 'Indosat Ooredoo', 'tz': 'Asia/Jakarta'},
        {'ip': '118.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Nagoya', 'lat': 35.1814, 'lon': 136.9064, 'isp': 'SoftBank', 'asn': 17676, 'org': 'SoftBank Corp', 'tz': 'Asia/Tokyo'},
        {'ip': '119.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Shenzhen', 'lat': 22.5431, 'lon': 114.0579, 'isp': 'China Telecom', 'asn': 4134, 'org': 'China Telecom', 'tz': 'Asia/Shanghai'},
        {'ip': '120.0.0.0', 'country': 'Australia', 'country_code': 'AU', 'city': 'Melbourne', 'lat': -37.8136, 'lon': 144.9631, 'isp': 'Optus', 'asn': 4804, 'org': 'SingTel Optus Pty Ltd', 'tz': 'Australia/Melbourne'},
        {'ip': '121.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'New Delhi', 'lat': 28.6139, 'lon': 77.2090, 'isp': 'BSNL', 'asn': 9829, 'org': 'Bharat Sanchar Nigam Limited', 'tz': 'Asia/Kolkata'},
        {'ip': '122.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'Chennai', 'lat': 13.0827, 'lon': 80.2707, 'isp': 'Reliance Jio', 'asn': 55836, 'org': 'Reliance Jio Infocomm', 'tz': 'Asia/Kolkata'},
        {'ip': '123.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Chengdu', 'lat': 30.5728, 'lon': 104.0668, 'isp': 'China Unicom', 'asn': 4837, 'org': 'China Unicom', 'tz': 'Asia/Shanghai'},
        {'ip': '124.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'Hyderabad', 'lat': 17.3850, 'lon': 78.4867, 'isp': 'Tata Communications', 'asn': 4755, 'org': 'Tata Communications Ltd', 'tz': 'Asia/Kolkata'},
        {'ip': '125.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Fukuoka', 'lat': 33.5904, 'lon': 130.4017, 'isp': 'NTT East', 'asn': 4713, 'org': 'NTT East Corporation', 'tz': 'Asia/Tokyo'},
        {'ip': '128.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Washington DC', 'lat': 38.9072, 'lon': -77.0369, 'isp': 'Lumen Technologies', 'asn': 22561, 'org': 'Lumen Technologies', 'tz': 'America/New_York'},
        {'ip': '130.0.0.0', 'country': 'Germany', 'country_code': 'DE', 'city': 'Munich', 'lat': 48.1351, 'lon': 11.5820, 'isp': 'M-net', 'asn': 8767, 'org': 'M-net Telekommunikations GmbH', 'tz': 'Europe/Berlin'},
        {'ip': '131.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Rio de Janeiro', 'lat': -22.9068, 'lon': -43.1729, 'isp': 'Claro', 'asn': 28573, 'org': 'Claro S.A.', 'tz': 'America/Sao_Paulo'},
        {'ip': '132.0.0.0', 'country': 'Israel', 'country_code': 'IL', 'city': 'Jerusalem', 'lat': 31.7683, 'lon': 35.2137, 'isp': 'Hot Mobile', 'asn': 1680, 'org': 'Hot Mobile Ltd', 'tz': 'Asia/Jerusalem'},
        {'ip': '133.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Sapporo', 'lat': 43.0619, 'lon': 141.3545, 'isp': 'NTT West', 'asn': 4713, 'org': 'NTT West Corporation', 'tz': 'Asia/Tokyo'},
        {'ip': '134.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Portland', 'lat': 45.5152, 'lon': -122.6784, 'isp': 'Comcast', 'asn': 7922, 'org': 'Comcast Cable', 'tz': 'America/Los_Angeles'},
        {'ip': '135.0.0.0', 'country': 'Canada', 'country_code': 'CA', 'city': 'Vancouver', 'lat': 49.2827, 'lon': -123.1207, 'isp': 'Shaw Communications', 'asn': 6327, 'org': 'Shaw Communications Inc', 'tz': 'America/Vancouver'},
        {'ip': '136.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Philadelphia', 'lat': 39.9526, 'lon': -75.1652, 'isp': 'Comcast', 'asn': 7922, 'org': 'Comcast Cable', 'tz': 'America/New_York'},
        {'ip': '137.0.0.0', 'country': 'Netherlands', 'country_code': 'NL', 'city': 'The Hague', 'lat': 52.0705, 'lon': 4.3007, 'isp': 'Ziggo', 'asn': 9143, 'org': 'VodafoneZiggo B.V.', 'tz': 'Europe/Amsterdam'},
        {'ip': '138.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Brasilia', 'lat': -15.7975, 'lon': -47.8919, 'isp': 'Vivo', 'asn': 18881, 'org': 'Telefonica Vivo', 'tz': 'America/Sao_Paulo'},
        {'ip': '139.0.0.0', 'country': 'Singapore', 'country_code': 'SG', 'city': 'Singapore', 'lat': 1.3521, 'lon': 103.8198, 'isp': 'StarHub', 'asn': 55430, 'org': 'StarHub Ltd', 'tz': 'Asia/Singapore'},
        {'ip': '140.0.0.0', 'country': 'Taiwan', 'country_code': 'TW', 'city': 'Taipei', 'lat': 25.0330, 'lon': 121.5654, 'isp': 'Chunghwa Telecom', 'asn': 3462, 'org': 'Chunghwa Telecom Co Ltd', 'tz': 'Asia/Taipei'},
        {'ip': '141.0.0.0', 'country': 'Germany', 'country_code': 'DE', 'city': 'Hamburg', 'lat': 53.5511, 'lon': 9.9937, 'isp': '1&1 Versatel', 'asn': 8881, 'org': '1&1 Versatel Deutschland GmbH', 'tz': 'Europe/Berlin'},
        {'ip': '142.0.0.0', 'country': 'Canada', 'country_code': 'CA', 'city': 'Montreal', 'lat': 45.5017, 'lon': -73.5673, 'isp': 'Bell Canada', 'asn': 577, 'org': 'Bell Canada', 'tz': 'America/Toronto'},
        {'ip': '143.0.0.0', 'country': 'United Kingdom', 'country_code': 'GB', 'city': 'Edinburgh', 'lat': 55.9533, 'lon': -3.1883, 'isp': 'TalkTalk', 'asn': 13285, 'org': 'TalkTalk Communications', 'tz': 'Europe/London'},
        {'ip': '144.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Detroit', 'lat': 42.3314, 'lon': -83.0458, 'isp': 'AT&T', 'asn': 7018, 'org': 'AT&T Mobility', 'tz': 'America/Detroit'},
        {'ip': '145.0.0.0', 'country': 'Netherlands', 'country_code': 'NL', 'city': 'Utrecht', 'lat': 52.0907, 'lon': 5.1214, 'isp': 'KPN', 'asn': 1136, 'org': 'KPN B.V.', 'tz': 'Europe/Amsterdam'},
        {'ip': '146.0.0.0', 'country': 'South Africa', 'country_code': 'ZA', 'city': 'Cape Town', 'lat': -33.9249, 'lon': 18.4241, 'isp': 'Vodacom', 'asn': 36994, 'org': 'Vodacom Group Ltd', 'tz': 'Africa/Johannesburg'},
        {'ip': '147.0.0.0', 'country': 'Austria', 'country_code': 'AT', 'city': 'Vienna', 'lat': 48.2082, 'lon': 16.3738, 'isp': 'A1 Telekom Austria', 'asn': 8447, 'org': 'A1 Telekom Austria AG', 'tz': 'Europe/Vienna'},
        {'ip': '148.0.0.0', 'country': 'Mexico', 'country_code': 'MX', 'city': 'Mexico City', 'lat': 19.4326, 'lon': -99.1332, 'isp': 'Telmex', 'asn': 8151, 'org': 'Telmex', 'tz': 'America/Mexico_City'},
        {'ip': '149.0.0.0', 'country': 'Poland', 'country_code': 'PL', 'city': 'Krakow', 'lat': 50.0647, 'lon': 19.9450, 'isp': 'T-Mobile Poland', 'asn': 12912, 'org': 'T-Mobile Polska S.A.', 'tz': 'Europe/Warsaw'},
        {'ip': '150.0.0.0', 'country': 'Australia', 'country_code': 'AU', 'city': 'Brisbane', 'lat': -27.4698, 'lon': 153.0251, 'isp': 'TPG Telecom', 'asn': 7545, 'org': 'TPG Telecom Limited', 'tz': 'Australia/Brisbane'},
        {'ip': '151.0.0.0', 'country': 'Italy', 'country_code': 'IT', 'city': 'Rome', 'lat': 41.9028, 'lon': 12.4964, 'isp': 'Vodafone Italy', 'asn': 30722, 'org': 'Vodafone Italia S.p.A.', 'tz': 'Europe/Rome'},
        {'ip': '152.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Raleigh', 'lat': 35.7796, 'lon': -78.6382, 'isp': 'CenturyLink', 'asn': 209, 'org': 'CenturyLink Communications', 'tz': 'America/New_York'},
        {'ip': '153.0.0.0', 'country': 'Japan', 'country_code': 'JP', 'city': 'Yokohama', 'lat': 35.4437, 'lon': 139.6380, 'isp': 'SoftBank', 'asn': 17676, 'org': 'SoftBank Corp', 'tz': 'Asia/Tokyo'},
        {'ip': '154.0.0.0', 'country': 'South Africa', 'country_code': 'ZA', 'city': 'Durban', 'lat': -29.8587, 'lon': 31.0218, 'isp': 'MTN Group', 'asn': 16637, 'org': 'MTN Group Ltd', 'tz': 'Africa/Johannesburg'},
        {'ip': '155.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Minneapolis', 'lat': 44.9778, 'lon': -93.2650, 'isp': 'US Internet', 'asn': 703, 'org': 'US Internet Corp', 'tz': 'America/Chicago'},
        {'ip': '156.0.0.0', 'country': 'United Arab Emirates', 'country_code': 'AE', 'city': 'Dubai', 'lat': 25.2048, 'lon': 55.2708, 'isp': 'Etisalat', 'asn': 8966, 'org': 'Emirates Telecommunications Corp', 'tz': 'Asia/Dubai'},
        {'ip': '157.0.0.0', 'country': 'South Korea', 'country_code': 'KR', 'city': 'Incheon', 'lat': 37.4563, 'lon': 126.7052, 'isp': 'LG U+', 'asn': 17858, 'org': 'LG Uplus Corp', 'tz': 'Asia/Seoul'},
        {'ip': '158.0.0.0', 'country': 'Sweden', 'country_code': 'SE', 'city': 'Gothenburg', 'lat': 57.7089, 'lon': 11.9746, 'isp': 'Telia', 'asn': 3301, 'org': 'Telia Sweden', 'tz': 'Europe/Stockholm'},
        {'ip': '159.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'San Antonio', 'lat': 29.4241, 'lon': -98.4936, 'isp': 'Rackspace', 'asn': 27357, 'org': 'Rackspace Technology', 'tz': 'America/Chicago'},
        {'ip': '160.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Salt Lake City', 'lat': 40.7608, 'lon': -111.8910, 'isp': 'Xmission', 'asn': 6315, 'org': 'Xmission Networks', 'tz': 'America/Denver'},
        {'ip': '161.0.0.0', 'country': 'Chile', 'country_code': 'CL', 'city': 'Santiago', 'lat': -33.4489, 'lon': -70.6693, 'isp': 'Movistar Chile', 'asn': 7418, 'org': 'Movistar Chile', 'tz': 'America/Santiago'},
        {'ip': '162.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Las Vegas', 'lat': 36.1699, 'lon': -115.1398, 'isp': 'Level 3', 'asn': 3356, 'org': 'Level 3 Communications', 'tz': 'America/Los_Angeles'},
        {'ip': '163.0.0.0', 'country': 'Argentina', 'country_code': 'AR', 'city': 'Buenos Aires', 'lat': -34.6037, 'lon': -58.3816, 'isp': 'Telecom Argentina', 'asn': 7303, 'org': 'Telecom Argentina S.A.', 'tz': 'America/Argentina/Buenos_Aires'},
        {'ip': '164.0.0.0', 'country': 'Ireland', 'country_code': 'IE', 'city': 'Dublin', 'lat': 53.3498, 'lon': -6.2603, 'isp': 'Eir', 'asn': 5466, 'org': 'Eircom Limited', 'tz': 'Europe/Dublin'},
        {'ip': '165.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Nashville', 'lat': 36.1627, 'lon': -86.7816, 'isp': 'AT&T', 'asn': 7018, 'org': 'AT&T', 'tz': 'America/Chicago'},
        {'ip': '166.0.0.0', 'country': 'New Zealand', 'country_code': 'NZ', 'city': 'Auckland', 'lat': -36.8485, 'lon': 174.7633, 'isp': 'Spark NZ', 'asn': 4771, 'org': 'Spark New Zealand Ltd', 'tz': 'Pacific/Auckland'},
        {'ip': '167.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Kansas City', 'lat': 39.0997, 'lon': -94.5786, 'isp': 'Google Fiber', 'asn': 16591, 'org': 'Google Fiber Inc', 'tz': 'America/Chicago'},
        {'ip': '168.0.0.0', 'country': 'Colombia', 'country_code': 'CO', 'city': 'Bogota', 'lat': 4.7110, 'lon': -74.0721, 'isp': 'Claro Colombia', 'asn': 13491, 'org': 'Claro Colombia S.A.', 'tz': 'America/Bogota'},
        {'ip': '169.0.0.0', 'country': 'South Africa', 'country_code': 'ZA', 'city': 'Pretoria', 'lat': -25.7479, 'lon': 28.2293, 'isp': 'Telkom SA', 'asn': 5713, 'org': 'Telkom SA Ltd', 'tz': 'Africa/Johannesburg'},
        {'ip': '170.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Salvador', 'lat': -12.9714, 'lon': -38.5014, 'isp': 'TIM Brazil', 'asn': 26615, 'org': 'TIM Brasil', 'tz': 'America/Sao_Paulo'},
        {'ip': '171.0.0.0', 'country': 'India', 'country_code': 'IN', 'city': 'Kolkata', 'lat': 22.5726, 'lon': 88.3639, 'isp': 'Vodafone Idea', 'asn': 55410, 'org': 'Vodafone Idea Limited', 'tz': 'Asia/Kolkata'},
        {'ip': '172.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Baltimore', 'lat': 39.2904, 'lon': -76.6122, 'isp': 'Comcast', 'asn': 7922, 'org': 'Comcast Business', 'tz': 'America/New_York'},
        {'ip': '173.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Orlando', 'lat': 28.5383, 'lon': -81.3792, 'isp': 'Spectrum', 'asn': 20115, 'org': 'Charter Communications', 'tz': 'America/New_York'},
        {'ip': '174.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Sacramento', 'lat': 38.5816, 'lon': -121.4944, 'isp': 'AT&T', 'asn': 7018, 'org': 'AT&T', 'tz': 'America/Los_Angeles'},
        {'ip': '175.0.0.0', 'country': 'South Korea', 'country_code': 'KR', 'city': 'Daegu', 'lat': 35.8714, 'lon': 128.6014, 'isp': 'KT Corporation', 'asn': 4766, 'org': 'KT Corporation', 'tz': 'Asia/Seoul'},
        {'ip': '176.0.0.0', 'country': 'France', 'country_code': 'FR', 'city': 'Marseille', 'lat': 43.2965, 'lon': 5.3698, 'isp': 'Free Mobile', 'asn': 12322, 'org': 'Free SAS', 'tz': 'Europe/Paris'},
        {'ip': '177.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Fortaleza', 'lat': -3.7319, 'lon': -38.5267, 'isp': 'Oi', 'asn': 7738, 'org': 'Oi S.A.', 'tz': 'America/Sao_Paulo'},
        {'ip': '178.0.0.0', 'country': 'Russia', 'country_code': 'RU', 'city': 'Novosibirsk', 'lat': 55.0084, 'lon': 82.9357, 'isp': 'TTK', 'asn': 20485, 'org': 'TransTeleCom', 'tz': 'Asia/Novosibirsk'},
        {'ip': '179.0.0.0', 'country': 'Peru', 'country_code': 'PE', 'city': 'Lima', 'lat': -12.0464, 'lon': -77.0428, 'isp': 'Claro Peru', 'asn': 12252, 'org': 'America Movil Peru', 'tz': 'America/Lima'},
        {'ip': '180.0.0.0', 'country': 'Thailand', 'country_code': 'TH', 'city': 'Chiang Mai', 'lat': 18.7883, 'lon': 98.9853, 'isp': 'AIS', 'asn': 131090, 'org': 'Advanced Info Service', 'tz': 'Asia/Bangkok'},
        {'ip': '181.0.0.0', 'country': 'Malaysia', 'country_code': 'MY', 'city': 'Kuala Lumpur', 'lat': 3.1390, 'lon': 101.6869, 'isp': 'TM Net', 'asn': 4788, 'org': 'Telekom Malaysia Bhd', 'tz': 'Asia/Kuala_Lumpur'},
        {'ip': '182.0.0.0', 'country': 'Vietnam', 'country_code': 'VN', 'city': 'Hanoi', 'lat': 21.0278, 'lon': 105.8342, 'isp': 'Viettel', 'asn': 7552, 'org': 'Viettel Group', 'tz': 'Asia/Ho_Chi_Minh'},
        {'ip': '183.0.0.0', 'country': 'China', 'country_code': 'CN', 'city': 'Nanjing', 'lat': 32.0603, 'lon': 118.7969, 'isp': 'China Mobile', 'asn': 9808, 'org': 'China Mobile', 'tz': 'Asia/Shanghai'},
        {'ip': '184.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'St. Louis', 'lat': 38.6270, 'lon': -90.1994, 'isp': 'CenturyLink', 'asn': 209, 'org': 'CenturyLink', 'tz': 'America/Chicago'},
        {'ip': '185.0.0.0', 'country': 'Germany', 'country_code': 'DE', 'city': 'Cologne', 'lat': 50.9375, 'lon': 6.9603, 'isp': 'Hetzner Online', 'asn': 24961, 'org': 'Hetzner Online GmbH', 'tz': 'Europe/Berlin'},
        {'ip': '186.0.0.0', 'country': 'Venezuela', 'country_code': 'VE', 'city': 'Caracas', 'lat': 10.4806, 'lon': -66.9036, 'isp': 'CANTV', 'asn': 8048, 'org': 'CANTV Servicios', 'tz': 'America/Caracas'},
        {'ip': '187.0.0.0', 'country': 'Mexico', 'country_code': 'MX', 'city': 'Guadalajara', 'lat': 20.6597, 'lon': -103.3496, 'isp': 'Izzi Telecom', 'asn': 28554, 'org': 'Izzi Telecom S.A.', 'tz': 'America/Mexico_City'},
        {'ip': '188.0.0.0', 'country': 'Poland', 'country_code': 'PL', 'city': 'Gdansk', 'lat': 54.3520, 'lon': 18.6466, 'isp': 'Play', 'asn': 21183, 'org': 'Play Communications S.A.', 'tz': 'Europe/Warsaw'},
        {'ip': '189.0.0.0', 'country': 'Brazil', 'country_code': 'BR', 'city': 'Belo Horizonte', 'lat': -19.9167, 'lon': -43.9345, 'isp': 'Algar Telecom', 'asn': 16735, 'org': 'Algar Telecom S.A.', 'tz': 'America/Sao_Paulo'},
        {'ip': '190.0.0.0', 'country': 'Argentina', 'country_code': 'AR', 'city': 'Cordoba', 'lat': -31.4201, 'lon': -64.1888, 'isp': 'Claro Argentina', 'asn': 11664, 'org': 'Claro Argentina S.A.', 'tz': 'America/Argentina/Buenos_Aires'},
        {'ip': '191.0.0.0', 'country': 'Colombia', 'country_code': 'CO', 'city': 'Medellin', 'lat': 6.2476, 'lon': -75.5658, 'isp': 'Tigo', 'asn': 13491, 'org': 'Tigo Colombia', 'tz': 'America/Bogota'},
        {'ip': '192.0.0.0', 'country': 'United States', 'country_code': 'US', 'city': 'Private Network', 'lat': 37.0000, 'lon': -97.0000, 'isp': 'Private Range', 'asn': 0, 'org': 'IANA Private Address', 'tz': 'America/Chicago'},
        {'ip': '193.0.0.0', 'country': 'Norway', 'country_code': 'NO', 'city': 'Bergen', 'lat': 60.3913, 'lon': 5.3221, 'isp': 'Get', 'asn': 41164, 'org': 'Get AS', 'tz': 'Europe/Oslo'},
        {'ip': '194.0.0.0', 'country': 'France', 'country_code': 'FR', 'city': 'Lyon', 'lat': 45.7640, 'lon': 4.8357, 'isp': 'SFR', 'asn': 15557, 'org': 'SFR S.A.', 'tz': 'Europe/Paris'},
        {'ip': '195.0.0.0', 'country': 'United Kingdom', 'country_code': 'GB', 'city': 'Leeds', 'lat': 53.8008, 'lon': -1.5491, 'isp': 'EE', 'asn': 12576, 'org': 'EE Limited', 'tz': 'Europe/London'},
    ]

    _KNOWN_SCANNER_RANGES: List[str] = ['13.', '23.', '33.', '34.', '35.', '37.', '45.', '66.']
    _KNOWN_DATACENTER_RANGES: List[str] = ['3.', '4.', '13.', '23.', '34.', '45.', '54.', '104.']
    _KNOWN_TOR_EXITS: List[str] = ['37.0.0.']

    def __init__(self, data_dir: Optional[str] = None) -> None:
        self._data_dir = data_dir
        self._by_ip: Dict[str, Dict[str, Any]] = {}
        self._country_counts: Dict[str, int] = {}
        for loc in self._LOCATIONS:
            self._by_ip[loc['ip']] = loc

    def lookup(self, ip_address: str) -> Dict[str, Any]:
        """Look up geographic and network information for an IP address.

        For IPs not in the internal database, generates plausible data
        based on the IP range.

        Args:
            ip_address: The IP address string.

        Returns:
            A dict with ``ip``, ``country``, ``country_code``, ``city``,
            ``latitude``, ``longitude``, ``isp``, ``asn``, ``org``,
            ``timezone``, ``is_proxy``, ``is_datacenter``, and ``is_tor``.
        """
        if ip_address in self._by_ip:
            loc = self._by_ip[ip_address]
            return self._enrich(ip_address, loc)

        return self._generate_lookup(ip_address)

    def bulk_lookup(self, ip_addresses: List[str]) -> List[Dict[str, Any]]:
        """Perform GeoIP lookups for multiple IP addresses.

        Args:
            ip_addresses: List of IP address strings.

        Returns:
            A list of lookup result dicts in the same order.
        """
        return [self.lookup(ip) for ip in ip_addresses]

    def get_country_stats(self) -> Dict[str, int]:
        """Return attack counts grouped by country.

        Returns:
            Dict mapping country name to count of lookups performed.
        """
        return dict(self._country_counts)

    @staticmethod
    def get_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate the great-circle distance between two coordinates.

        Uses the Haversine formula.

        Args:
            lat1: Latitude of point 1 in degrees.
            lon1: Longitude of point 1 in degrees.
            lat2: Latitude of point 2 in degrees.
            lon2: Longitude of point 2 in degrees.

        Returns:
            Distance in kilometers.
        """
        r = 6371.0
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        a = math.sin(dlat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        return r * c

    def get_threat_info(self, ip_address: str) -> Dict[str, Any]:
        """Combine GeoIP lookup with known threat data.

        Checks against known scanner ranges, datacenter IPs, and
        Tor exit nodes.

        Args:
            ip_address: The IP address string.

        Returns:
            A dict with GeoIP fields plus threat intelligence flags.
        """
        geo = self.lookup(ip_address)
        is_scanner = any(ip_address.startswith(r) for r in self._KNOWN_SCANNER_RANGES)
        is_dc = any(ip_address.startswith(r) for r in self._KNOWN_DATACENTER_RANGES)
        is_tor = any(ip_address.startswith(r) for r in self._KNOWN_TOR_EXITS)

        threat_score = 0
        threat_factors: List[str] = []

        if is_scanner:
            threat_score += 25
            threat_factors.append('Known scanner range')
        if is_dc:
            threat_score += 15
            threat_factors.append('Datacenter IP range')
        if is_tor:
            threat_score += 40
            threat_factors.append('Tor exit node')
        if geo.get('is_proxy'):
            threat_score += 20
            threat_factors.append('Proxy/VPN detected')
        if geo.get('country_code') in ('RU', 'CN', 'KP', 'IR'):
            threat_score += 10
            threat_factors.append(f'High-risk country ({geo["country_code"]})')

        threat_score = min(100, threat_score)

        geo['threat_score'] = threat_score
        geo['threat_factors'] = threat_factors
        geo['threat_level'] = 'critical' if threat_score >= 70 else 'high' if threat_score >= 40 else 'medium' if threat_score >= 15 else 'low'
        return geo

    def _enrich(self, ip_address: str, loc: Dict[str, Any]) -> Dict[str, Any]:
        is_proxy = ip_address.startswith(('23.', '45.', '37.')) or int(ip_address.split('.')[0]) % 7 == 0
        is_dc = any(ip_address.startswith(r) for r in self._KNOWN_DATACENTER_RANGES)
        is_tor = any(ip_address.startswith(r) for r in self._KNOWN_TOR_EXITS)
        country = loc['country']
        self._country_counts[country] = self._country_counts.get(country, 0) + 1
        return {
            'ip': ip_address,
            'country': country,
            'country_code': loc['country_code'],
            'city': loc['city'],
            'latitude': loc['lat'],
            'longitude': loc['lon'],
            'isp': loc['isp'],
            'asn': loc['asn'],
            'org': loc['org'],
            'timezone': loc['tz'],
            'is_proxy': is_proxy,
            'is_datacenter': is_dc,
            'is_tor': is_tor,
        }

    def _generate_lookup(self, ip_address: str) -> Dict[str, Any]:
        parts = ip_address.split('.')
        if len(parts) == 4 and parts[0].isdigit():
            first_octet = int(parts[0])
            idx = first_octet % len(self._LOCATIONS)
            base = self._LOCATIONS[idx]
        else:
            base = self._LOCATIONS[len(self._LOCATIONS) // 2]

        import random as _random
        rng = _random.Random(ip_address)

        lat_offset = rng.uniform(-2.0, 2.0)
        lon_offset = rng.uniform(-2.0, 2.0)
        is_proxy = first_octet % 7 == 0 if 'first_octet' in dir() else False
        is_dc = ip_address.startswith(('3.', '4.', '13.', '23.', '34.', '45.', '54.'))
        is_tor = ip_address.startswith('37.0.0.')

        country = base['country']
        self._country_counts[country] = self._country_counts.get(country, 0) + 1

        return {
            'ip': ip_address,
            'country': country,
            'country_code': base['country_code'],
            'city': base['city'],
            'latitude': round(base['lat'] + lat_offset, 4),
            'longitude': round(base['lon'] + lon_offset, 4),
            'isp': base['isp'],
            'asn': base['asn'],
            'org': base['org'],
            'timezone': base['tz'],
            'is_proxy': is_proxy,
            'is_datacenter': is_dc,
            'is_tor': is_tor,
        }


def _escape_xml(text: str) -> str:
    """Escape special XML characters in a string.

    Args:
        text: The input string.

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
