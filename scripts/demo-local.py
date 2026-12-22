#!/usr/bin/env python3
"""Fixture-only alert demo. No external packets, live auth logs or enforcement."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "192.0.2.10"
REMOTE = "203.0.113.10"


def wait_for(predicate, label, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except (OSError, sqlite3.Error):
            pass
        time.sleep(0.1)
    raise RuntimeError("timeout: " + label)


def count(db, table, kind, subject):
    assert table in ("events", "alerts")
    with sqlite3.connect(db) as conn:
        return conn.execute(
            f"SELECT count(*) FROM {table} WHERE kind=? AND subject=?",
            (kind, subject),
        ).fetchone()[0]


def stats(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    rss = next(int(line.split()[1]) for line in status.splitlines()
               if line.startswith("VmRSS:"))
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return rss, int(fields[11]) + int(fields[12])


def send(uds, kind, subject, details):
    event = {"schema_version": 1, "timestamp": datetime.now(timezone.utc).isoformat(),
             "source": "synthetic", "kind": kind, "subject": subject, "details": details}
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        conn.connect(str(uds))
        conn.sendall((json.dumps(event) + "\n").encode())
        with conn.makefile("rb") as reply:
            assert json.loads(reply.readline(256)).get("ok") is True


def health(port):
    with urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as r:
        return r.status == 200


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/release")
    args = parser.parse_args()
    processes = []
    with tempfile.TemporaryDirectory(prefix="sentinel-demo-") as tmp:
        d = Path(tmp)
        uds, db, auth, rules = [d / name for name in
                               ("events.sock", "events.sqlite", "fixture.log", "demo.toml")]
        auth.touch()
        original = (ROOT / "rules/default.toml").read_text()
        assert original.count("allowed_remote = []") == 1
        rules.write_text(original.replace("allowed_remote = []",
                                          'allowed_remote = ["198.51.100.20"]'))
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        try:
            collector = subprocess.Popen([
                str(args.bin_dir.resolve() / "sentinel-collector"),
                "--socket", str(uds), "--db", str(db), "--panel", f"127.0.0.1:{port}",
                "--rules", str(rules),
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(collector)
            wait_for(lambda: uds.exists() and health(port), "collector")
            agent = subprocess.Popen([
                str(args.bin_dir.resolve() / "sentinel-agent"),
                "--socket", str(uds), "--interval-ms", "250", "--auth-file", str(auth),
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(agent)
            time.sleep(1)
            fixture = f"Dec 23 00:00:00 host sshd[123]: Failed password for invalid user demo from {FIXTURE} port 1234 ssh2\n"
            with auth.open("a") as f:
                f.write(fixture * 4)
            wait_for(lambda: count(db, "events", "ssh_auth_failure", FIXTURE) == 4, "four failures")
            assert count(db, "alerts", "ssh_failures", FIXTURE) == 0
            print("Before: four fixture failure events, zero SSH alerts.", flush=True)
            with auth.open("a") as f:
                f.write(fixture)
            wait_for(lambda: count(db, "alerts", "ssh_failures", FIXTURE) == 1, "fifth failure")
            with sqlite3.connect(db) as conn:
                c = conn.execute("SELECT count FROM alerts WHERE kind='ssh_failures' AND subject=?",
                                 (FIXTURE,)).fetchone()[0]
                row = conn.execute("SELECT details_json FROM events WHERE kind='ssh_auth_failure' AND subject=? LIMIT 1",
                                   (FIXTURE,)).fetchone()[0]
                assert c == 5 and "Failed password" not in row and "demo" not in row
                print("After:", json.dumps({"kind":"ssh_failures","subject":FIXTURE,"count":c}), flush=True)
                print("Sanitized fixture details:", row, flush=True)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                endpoint = f"tcp:127.0.0.1:{listener.getsockname()[1]}"
                wait_for(lambda: count(db, "alerts", "new_listener", endpoint) == 1, "loopback listener")
                print("New loopback listener alert: PASS", flush=True)
            subject = f"connection:tcp:{REMOTE}:443"
            send(uds, "connection_seen", subject, {"protocol":"tcp", "remote_addr":REMOTE, "remote_port":"443"})
            wait_for(lambda: count(db, "alerts", "unexpected_connection", subject) == 1, "synthetic remote endpoint")
            print("Unexpected remote fixture alert: PASS (no connection attempted)", flush=True)
            ticks = os.sysconf("SC_CLK_TCK")
            t0 = time.monotonic()
            a0, c0 = stats(agent.pid), stats(collector.pid)
            time.sleep(2)
            a1, c1 = stats(agent.pid), stats(collector.pid)
            elapsed = time.monotonic() - t0
            for name, b, a in (("agent",a0,a1),("collector",c0,c1)):
                print(f"{name}: RSS {a[0]/1024:.2f} MiB, CPU {(a[1]-b[1])*100/(ticks*elapsed):.2f}% of one logical CPU", flush=True)
            print("Enforcement: NOT IMPLEMENTED. No firewall rules installed.", flush=True)
        finally:
            for proc in reversed(processes):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    main()
