#!/usr/bin/env python3
"""Read-only live checks plus an isolated, same-UID local regression.

Run the entire fixture suite as the Sentinel service account. It creates its
own temporary collector, socket, database, panel and agent; existing services
are never restarted or modified. Outputs contain PASS names and counts only.
"""

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from urllib.request import urlopen


def inspect_live(db_path, socket_path, panel):
    db_uri = f"file:{db_path}?mode=ro"
    with sqlite3.connect(db_uri, uri=True, timeout=5) as db:
        event_count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alert_count = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    mode = os.stat(socket_path).st_mode
    if not stat.S_ISSOCK(mode):
        raise AssertionError("live socket path is not a Unix socket")
    if not panel.startswith("http://127.0.0.1:"):
        raise ValueError("live panel must use loopback 127.0.0.1")
    with urlopen(panel + "/health", timeout=3) as response:
        if response.status != 200:
            raise AssertionError("live panel health failed")
    with urlopen(panel + "/api/alerts", timeout=3) as response:
        alerts = json.load(response)
        if not isinstance(alerts, list):
            raise AssertionError("live panel alerts response is not a list")
    with urlopen(panel + "/api/summary", timeout=3) as response:
        summary = json.load(response)
        if not isinstance(summary, dict):
            raise AssertionError("live panel summary response is not an object")
    return {
        "live_db_readonly": "PASS",
        "live_event_count": event_count,
        "live_alert_count": alert_count,
        "live_socket": "PASS",
        "live_panel_health": "PASS",
        "live_panel_alerts": "PASS",
        "live_panel_summary": "PASS",
    }


def verify_live_journal(db_path):
    # 127.0.0.254 is a test-only loopback marker, never an actual login peer.
    def observed():
        uri = f"file:{db_path}?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=5) as db:
            return db.execute(
                "SELECT COUNT(*) FROM events WHERE kind='ssh_auth_failure' AND source='agent' AND subject='127.0.0.254'"
            ).fetchone()[0]

    before = observed()
    subprocess.run(
        ["systemd-cat", "-t", "sshd"],
        input="Failed password for sentinel-fixture from 127.0.0.254 port 22\n",
        text=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if observed() > before:
            return {"live_agent_journal_synthetic": "PASS"}
        time.sleep(0.5)
    raise AssertionError("deployed agent did not record synthetic journald event")


def verify_live_canary(db_path, canary_path, service_user):
    info = canary_path.stat()
    if info.st_uid != pwd.getpwnam(service_user).pw_uid or info.st_mode & 0o077:
        raise PermissionError("canary must be service-owned and private")
    original = canary_path.read_bytes()
    if len(original) > 1024:
        raise ValueError("canary unexpectedly large")

    def observed():
        uri = f"file:{db_path}?mode=ro"
        with sqlite3.connect(uri, uri=True, timeout=5) as db:
            return db.execute(
                "SELECT COUNT(*) FROM events WHERE kind='file_changed' AND source='agent' AND subject=?",
                (str(canary_path),),
            ).fetchone()[0]

    before = observed()
    fixture = b"sentinel-live-canary-probe\n"
    if original == fixture:
        fixture = b"sentinel-live-canary-probe-2\n"
    try:
        canary_path.write_bytes(fixture)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if observed() > before:
                return {"live_agent_file_canary": "PASS"}
            time.sleep(0.5)
        raise AssertionError("deployed agent did not observe canary change")
    finally:
        canary_path.write_bytes(original)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--service-user", default="rust-sentinel")
    parser.add_argument("--live-db", type=Path)
    parser.add_argument("--live-socket", type=Path)
    parser.add_argument("--live-panel")
    parser.add_argument("--live-canary", type=Path, default=Path("/var/lib/rust-sentinel/integrity-canary.txt"))
    parser.add_argument("--isolated-only", action="store_true", help="WSL dry run without existing service")
    args = parser.parse_args()
    if not args.isolated_only and not all((args.live_db, args.live_socket, args.live_panel)):
        parser.error("live mode requires --live-db, --live-socket and --live-panel")
    if not args.bin_dir.is_absolute():
        parser.error("--bin-dir must be absolute")
    required = ("sentinel-agent", "sentinel-collector", "sentinel-export")
    if any(not (args.bin_dir / name).is_file() for name in required):
        parser.error("bin-dir lacks a Sentinel binary")

    report = {}
    if not args.isolated_only:
        report.update(inspect_live(args.live_db, args.live_socket, args.live_panel))
        report.update(verify_live_journal(args.live_db))
        report.update(verify_live_canary(args.live_db, args.live_canary, args.service_user))

    harness = Path(__file__).with_name("e2e_wsl.py").resolve()
    command = [sys.executable, str(harness), "--bin-dir", str(args.bin_dir)]
    if os.geteuid() == 0:
        account = pwd.getpwnam(args.service_user)
        if account.pw_uid == 0:
            raise ValueError("service account must be non-root")
        command = [
            "runuser", "-u", args.service_user, "-g", args.service_user,
            "-G", "systemd-journal", "--", *command,
        ]
    elif pwd.getpwuid(os.geteuid()).pw_name != args.service_user and not args.isolated_only:
        raise PermissionError("live regression must run as root or service user")
    completed = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if completed.returncode != 0:
        # Only a bounded, sanitized assertion label leaves the child process.
        tail = completed.stderr.splitlines()[-1] if completed.stderr else ""
        label = tail if tail.startswith(("AssertionError:", "RuntimeError:")) else "unclassified"
        label = re.sub(r"[^A-Za-z0-9 _:-]", "", label)[:120]
        raise RuntimeError(f"isolated regression failed (exit {completed.returncode}): {label}")
    checks = json.loads(completed.stdout)
    if not checks or any(value != "PASS" for value in checks.values()):
        raise AssertionError("isolated regression did not pass all checks")
    report["isolated_checks_passed"] = len(checks)
    report["isolated_regression"] = "PASS"
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
