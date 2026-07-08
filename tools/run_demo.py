from __future__ import annotations

import time
from pathlib import Path

from honeypot.attack_simulator import AttackSimulator
from honeypot.config import HoneypotConfig
from honeypot.database import AttackDatabase
from honeypot.ftp_server import FTPService
from honeypot.http_server import HTTPService
from honeypot.ssh_server import SSHService
from honeypot.telnet_server import TelnetService


def main() -> None:
    print("=" * 60)
    print("  Honeypot — Demo Mode")
    print("=" * 60)

    config = HoneypotConfig()
    db = AttackDatabase(Path(config.get("database", "path", default="data/attacks.db")))

    db.clear()

    sec_user = config.get("secret_access", "username", default=None)
    sec_pass = config.get("secret_access", "password", default=None)

    ssh = SSHService(
        host="0.0.0.0", port=config.ssh_port,
        host_key_path=Path(config.get("ssh", "host_key", default="data/host_rsa_key")),
        database=db, secret_username=sec_user, secret_password=sec_pass,
    )
    http = HTTPService(
        host="0.0.0.0", port=config.http_port, database=db,
        secret_username=sec_user, secret_password=sec_pass,
    )
    ftp = FTPService(
        host="0.0.0.0", port=config.get("ftp", "port", default=21), database=db,
        secret_username=sec_user, secret_password=sec_pass,
    )
    telnet = TelnetService(
        host="0.0.0.0", port=config.get("telnet", "port", default=23), database=db,
        secret_username=sec_user, secret_password=sec_pass,
    )

    services = [("SSH", ssh), ("HTTP", http), ("FTP", ftp), ("Telnet", telnet)]
    for name, svc in services:
        print(f"Starting {name} honeypot...")
        svc.start()
        time.sleep(0.3)

    time.sleep(1)

    print("\nRunning attack simulations...\n")
    simulator = AttackSimulator(delay=0.5)
    summary = simulator.run_demo(ssh_count=8, http_count=8, ftp_count=5, telnet_count=5)

    print(f"\n{'=' * 60}")
    print("  Demo Results")
    print(f"{'=' * 60}")
    for key, label in [("ssh", "SSH"), ("http", "HTTP"), ("ftp", "FTP"), ("telnet", "TELNET")]:
        a = summary.get(f"{key}_attempts", 0)
        s = summary.get(f"{key}_successful", 0)
        if a:
            print(f"  {label:6s}: {s}/{a} successful")
    print(f"  Total attacks:  {summary['total']}")
    print(f"  Database records: {db.attack_count}")
    print()

    stats = db.get_statistics()
    print("  Top attacker IPs:")
    for ip, count in stats.get("top_ips", []):
        print(f"    {ip:20s}: {count} times")

    print("\n  Attacks by service:")
    for svc, count in stats.get("by_service", {}).items():
        print(f"    {svc:6s}: {count}")

    print("\nStopping services...")
    for name, svc in services:
        svc.stop()

    print("\n" + "=" * 60)
    print("  Demo complete. Check logs/ for detailed output.")
    print("  Run: honeypot dashboard  to open the live dashboard.")
    print("  Run: honeypot report -o data/report.csv  to export report.")
    print("=" * 60)


if __name__ == "__main__":
    main()
