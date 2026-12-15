#!/usr/bin/env python3
"""Harmless local collector check; no authentication attempts or network scan."""

import json
import socket
import sqlite3
from datetime import datetime, timezone
from urllib.request import urlopen

SOCKET = "/var/lib/rust-sentinel/events.sock"
DATABASE = "/var/lib/rust-sentinel/events.sqlite"
SUBJECT = "127.0.0.2"  # test-only loopback address


def alert_count() -> int:
    with sqlite3.connect(DATABASE) as db:
        return db.execute(
            "SELECT count(*) FROM alerts WHERE kind='ssh_failures' AND subject=?",
            (SUBJECT,),
        ).fetchone()[0]


def send() -> None:
    event = {
        "schema_version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "synthetic",
        "kind": "ssh_auth_failure",
        "subject": "sshd",
        "details": {"auth_method": "failed_password", "remote_addr": SUBJECT},
    }
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(SOCKET)
        client.sendall((json.dumps(event) + "\n").encode())
        response = client.recv(256)
    if not json.loads(response).get("ok"):
        raise RuntimeError("collector rejected synthetic event")


if __name__ == "__main__":
    before = alert_count()
    for _ in range(6):
        send()
    after = alert_count()
    if after != before + 1:
        raise RuntimeError(f"alert count mismatch: {before} -> {after}")
    with urlopen("http://127.0.0.1:8787/health", timeout=2) as response:
        if response.status != 200 or not json.load(response).get("ok"):
            raise RuntimeError("panel health failed")
    print(f"VDS_SYNTHETIC_PASS alerts={before}->{after} events_sent=6")
