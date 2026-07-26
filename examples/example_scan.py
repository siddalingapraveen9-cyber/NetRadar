"""
Anthardrishti v5 — Example: record a network scan and query host history.

Run: python examples/example_scan.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime
from netradar.storage.database import Database
from netradar.storage.models import Host, Port

DB_PATH = "/tmp/netradar_example.db"


def main() -> None:
    db = Database(DB_PATH)
    print(f"Database: {db.db_path}")

    # Simulate saving several scan observations
    scan_data = [
        ("192.168.1.1", True, [80, 443, 22]),
        ("192.168.1.2", True, [22]),
        ("192.168.1.3", False, []),
        ("192.168.1.100", True, [80]),
    ]

    print("\n--- Saving hosts ---")
    for ip, reachable, port_nums in scan_data:
        ports = [Port(number=n, state="open") for n in port_nums]
        host = Host(ip=ip, is_reachable=reachable, ports=ports, hostname=f"device-{ip.split('.')[-1]}")
        row_id = db.save_host(host)
        status = "UP" if reachable else "DOWN"
        print(f"  [{status}] {ip}  ports={port_nums}  (id={row_id})")

    # Query
    print("\n--- Host lookup ---")
    h = db.get_host("192.168.1.1")
    print(f"  Latest observation for 192.168.1.1: reachable={h.is_reachable}, ports={[p.number for p in h.ports]}")

    print("\n--- All hosts ---")
    hosts = db.get_hosts()
    for h in hosts:
        print(f"  {h.ip}  reachable={h.is_reachable}  ports={[p.number for p in h.ports]}")

    print("\n--- Database stats ---")
    stats = db.get_database_stats()
    for k, v in stats.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
