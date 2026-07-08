from __future__ import annotations

import logging
import random
import socket
import time
from typing import Any, Dict, List, Optional

import paramiko
import requests

from honeypot.config import HoneypotConfig

_logger = logging.getLogger("honeypot.simulator")


class AttackSimulator:
    def __init__(self, config: Optional[HoneypotConfig] = None, delay: float = 1.0) -> None:
        self.config = config or HoneypotConfig()
        self.delay = delay
        self._results: Dict[str, int] = {
            "ssh_attempts": 0, "ssh_success": 0,
            "http_attempts": 0,
            "ftp_attempts": 0,
            "telnet_attempts": 0,
        }

    def simulate_ssh_attacks(
        self, host: str = "127.0.0.1", port: int = 2222,
        users: Optional[List[str]] = None, passwords: Optional[List[str]] = None,
        count: int = 5,
    ) -> List[Dict[str, Any]]:
        if users is None:
            users = self.config.get("simulator", "ssh_targets", 0, "users",
                                     default=["admin", "root", "test"])
        if passwords is None:
            passwords = self.config.get("simulator", "ssh_targets", 0, "passwords",
                                         default=["admin", "password", "123456"])
        results = []
        for _ in range(count):
            username = random.choice(users)
            password = random.choice(passwords)
            attempt = self._ssh_login(host, port, username, password)
            results.append(attempt)
            self._results["ssh_attempts"] += 1
            if attempt.get("success"):
                self._results["ssh_success"] += 1
            time.sleep(self.delay)
        return results

    def _ssh_login(self, host: str, port: int, username: str, password: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "service": "SSH", "host": host, "port": port,
            "username": username, "password": password,
            "success": False, "output": "", "error": "",
        }
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host, port=port, username=username, password=password,
                timeout=10, look_for_keys=False, allow_agent=False,
            )
            result["success"] = True
            for cmd in ["whoami", "pwd", "ls", "uname -a"]:
                try:
                    _, stdout, _ = client.exec_command(cmd, timeout=5)
                    output = stdout.read().decode("utf-8", errors="replace").strip()
                    if output:
                        result["output"] += f"$ {cmd}\n{output}\n"
                except Exception:
                    pass
            _logger.info("SSH login SUCCESS: %s:%s %s:%s", host, port, username, password)
            client.close()
        except (paramiko.AuthenticationException, paramiko.SSHException, OSError) as e:
            result["error"] = str(e)
        except Exception as e:
            result["error"] = str(e)
        return result

    def simulate_http_attacks(
        self, url: str = "http://127.0.0.1:8080/login",
        users: Optional[List[str]] = None, passwords: Optional[List[str]] = None,
        count: int = 5,
    ) -> List[Dict[str, Any]]:
        if users is None:
            users = self.config.get("simulator", "http_targets", 0, "users",
                                     default=["admin", "administrator"])
        if passwords is None:
            passwords = self.config.get("simulator", "http_targets", 0, "passwords",
                                         default=["admin", "password", "admin123"])
        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "python-requests/2.31.0", "curl/7.81.0",
        ]
        results = []
        for _ in range(count):
            username = random.choice(users)
            password = random.choice(passwords)
            ua = random.choice(user_agents)
            attempt = self._http_login(url, username, password, ua)
            results.append(attempt)
            self._results["http_attempts"] += 1
            time.sleep(self.delay)
        return results

    def _http_login(self, url: str, username: str, password: str, user_agent: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "service": "HTTP", "url": url, "username": username, "password": password,
            "success": False, "status_code": 0, "headers": {},
        }
        headers = {
            "User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.5",
        }
        try:
            response = requests.post(
                url, data={"username": username, "password": password},
                headers=headers, timeout=10, allow_redirects=False,
            )
            result["status_code"] = response.status_code
            result["headers"] = dict(response.headers)
            result["success"] = True
            _logger.info("HTTP login: %s %s:%s -> %d", url, username, password, response.status_code)
        except requests.RequestException as e:
            result["error"] = str(e)
        return result

    def simulate_ftp_attacks(
        self, host: str = "127.0.0.1", port: int = 21,
        users: Optional[List[str]] = None, passwords: Optional[List[str]] = None,
        count: int = 5,
    ) -> List[Dict[str, Any]]:
        if users is None:
            users = ["admin", "root", "anonymous", "ftp", "test"]
        if passwords is None:
            passwords = ["admin", "password", "123456", "ftp", "anonymous", "root"]
        results = []
        for _ in range(count):
            username = random.choice(users)
            password = random.choice(passwords)
            attempt = self._ftp_login(host, port, username, password)
            results.append(attempt)
            self._results["ftp_attempts"] += 1
            time.sleep(self.delay)
        return results

    def _ftp_login(self, host: str, port: int, username: str, password: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "service": "FTP", "host": host, "port": port,
            "username": username, "password": password,
            "success": False, "banner": "", "error": "",
        }
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((host, port))
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            result["banner"] = banner
            sock.sendall(f"USER {username}\r\n".encode())
            sock.recv(1024)
            sock.sendall(f"PASS {password}\r\n".encode())
            resp = sock.recv(1024).decode("utf-8", errors="replace")
            result["success"] = "230" in resp or "Logged" in resp
            _logger.info("FTP login: %s:%s %s:%s -> %s", host, port, username, password, resp[:60])
            sock.close()
        except (OSError, socket.timeout) as e:
            result["error"] = str(e)
        return result

    def simulate_telnet_attacks(
        self, host: str = "127.0.0.1", port: int = 23,
        users: Optional[List[str]] = None, passwords: Optional[List[str]] = None,
        count: int = 5,
    ) -> List[Dict[str, Any]]:
        if users is None:
            users = ["admin", "root", "test", "cisco", "ubnt"]
        if passwords is None:
            passwords = ["admin", "password", "123456", "cisco", "ubnt", "root"]
        results = []
        for _ in range(count):
            username = random.choice(users)
            password = random.choice(passwords)
            attempt = self._telnet_login(host, port, username, password)
            results.append(attempt)
            self._results["telnet_attempts"] += 1
            time.sleep(self.delay)
        return results

    def _telnet_login(self, host: str, port: int, username: str, password: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "service": "TELNET", "host": host, "port": port,
            "username": username, "password": password,
            "success": False, "banner": "", "error": "",
        }
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((host, port))
            data = b""
            while True:
                try:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                    if b"login:" in data or b"ogon:" in data:
                        break
                except socket.timeout:
                    break
            result["banner"] = data.decode("utf-8", errors="replace")[:200]
            sock.sendall(f"{username}\r\n".encode())
            data = b""
            while True:
                try:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                    if b"assword:" in data:
                        break
                except socket.timeout:
                    break
            sock.sendall(f"{password}\r\n".encode())
            data = b""
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"incorrect" in data.lower() or b"# " in data or b"$ " in data:
                        break
            except socket.timeout:
                pass
            response = data.decode("utf-8", errors="replace")
            result["success"] = "# " in response or "$ " in response or "GRANTED" in response
            _logger.info("Telnet login: %s:%s %s:%s -> %s", host, port, username, password, response[:60])
            sock.close()
        except (OSError, socket.timeout) as e:
            result["error"] = str(e)
        return result

    def run_demo(self, ssh_count: int = 5, http_count: int = 5,
                 ftp_count: int = 0, telnet_count: int = 0) -> Dict[str, Any]:
        _logger.info("=== Attack Simulator Demo ===")
        if ssh_count:
            _logger.info("SSH target:   127.0.0.1:2222 (%d attempts)", ssh_count)
        if http_count:
            _logger.info("HTTP target:  http://127.0.0.1:8080/login (%d attempts)", http_count)
        if ftp_count:
            _logger.info("FTP target:   127.0.0.1:21 (%d attempts)", ftp_count)
        if telnet_count:
            _logger.info("Telnet target: 127.0.0.1:23 (%d attempts)", telnet_count)

        ssh_results = self.simulate_ssh_attacks(count=ssh_count) if ssh_count else []
        http_results = self.simulate_http_attacks(count=http_count) if http_count else []
        ftp_results = self.simulate_ftp_attacks(count=ftp_count) if ftp_count else []
        telnet_results = self.simulate_telnet_attacks(count=telnet_count) if telnet_count else []

        summary: Dict[str, Any] = {
            "ssh_attempts": len(ssh_results),
            "ssh_successful": sum(1 for r in ssh_results if r.get("success")),
            "http_attempts": len(http_results),
            "http_successful": sum(1 for r in http_results if r.get("success")),
            "ftp_attempts": len(ftp_results),
            "ftp_successful": sum(1 for r in ftp_results if r.get("success")),
            "telnet_attempts": len(telnet_results),
            "telnet_successful": sum(1 for r in telnet_results if r.get("success")),
            "total": len(ssh_results) + len(http_results) + len(ftp_results) + len(telnet_results),
        }

        _logger.info("=== Demo Complete ===")
        parts = []
        for k in ["ssh", "http", "ftp", "telnet"]:
            a = summary.get(f"{k}_attempts", 0)
            s = summary.get(f"{k}_successful", 0)
            if a:
                parts.append(f"{k.upper()}: {s}/{a}")
        _logger.info(" | ".join(parts))

        return summary

    @property
    def results(self) -> Dict[str, int]:
        return dict(self._results)
