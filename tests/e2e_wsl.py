#!/usr/bin/env python3
"""Local Debian WSL smoke test. Uses only synthetic auth data and loopback sockets."""

import argparse
import json
import os
import shutil
import signal
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen


def wait_for(predicate, label, timeout=20):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, ValueError, json.JSONDecodeError):
            pass
        time.sleep(0.2)
    raise AssertionError(f"timed out: {label}")


def send(socket_path, event):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(3)
        connection.connect(str(socket_path))
        connection.sendall((json.dumps(event) + "\n").encode())
        with connection.makefile("rb") as response:
            assert json.loads(response.readline(256)).get("ok") is True


def event(kind, subject="fixture"):
    return {
        "schema_version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "synthetic",
        "kind": kind,
        "subject": subject,
        "details": {},
    }


def start(command):
    return subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def stop(process):
    if process is not None and process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


def db_rows(db):
    with sqlite3.connect(db) as connection:
        tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return {name: connection.execute(f'SELECT * FROM "{name}"').fetchall() for name in tables}


def count(db, table, kind=None, subject=None):
    if not db.exists():
        return 0
    query = f'SELECT COUNT(*) FROM "{table}" WHERE 1=1'
    parameters = []
    if kind is not None:
        query += " AND kind=?"
        parameters.append(kind)
    if subject is not None:
        query += " AND subject=?"
        parameters.append(subject)
    with sqlite3.connect(db) as connection:
        return connection.execute(query, parameters).fetchone()[0]


def subject_exists(db, kind, fragment):
    with sqlite3.connect(db) as connection:
        return connection.execute(
            "SELECT EXISTS(SELECT 1 FROM events WHERE kind=? AND subject LIKE ?)",
            (kind, f"%{fragment}%"),
        ).fetchone()[0] == 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    args = parser.parse_args()
    collector_bin = args.bin_dir / "sentinel-collector"
    agent_bin = args.bin_dir / "sentinel-agent"
    exporter_bin = args.bin_dir / "sentinel-export"
    for binary in (collector_bin, agent_bin, exporter_bin):
        if not binary.is_file():
            raise SystemExit(f"missing {binary}; run cargo build --workspace")

    results = {}
    with tempfile.TemporaryDirectory(prefix="sentinel-e2e-") as temp:
        directory = Path(temp)
        uds = directory / "collector.sock"
        db = directory / "events.sqlite"
        watched = directory / "watched.txt"
        auth = directory / "auth-fixture.log"
        watched.write_text("initial", encoding="utf-8")
        auth.write_text("", encoding="utf-8")
        with socket.socket() as port_probe:
            port_probe.bind(("127.0.0.1", 0))
            panel_port = port_probe.getsockname()[1]
        panel = f"http://127.0.0.1:{panel_port}"
        deliveries = []

        class MockWebhook(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                deliveries.append(json.loads(body))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_):
                pass

        mock = HTTPServer(("127.0.0.1", 0), MockWebhook)
        mock_thread = threading.Thread(target=mock.serve_forever, daemon=True)
        mock_thread.start()
        collector_cmd = [
            str(collector_bin), "--socket", str(uds), "--db", str(db),
            "--panel", f"127.0.0.1:{panel_port}",
            "--webhook", f"127.0.0.1:{mock.server_port}",
        ]
        collector = start(collector_cmd)
        agent = None
        sleeper = None
        try:
            wait_for(lambda: uds.exists() and urlopen(panel + "/health", timeout=1).status == 200, "collector health")
            results["collector_health"] = "PASS"
            with socket.socket(socket.AF_UNIX) as connection:
                connection.connect(str(uds))
                connection.sendall(b'{"schema_version":99}\n')
            wait_for(lambda: collector.poll() is None, "invalid schema does not crash collector")
            results["invalid_schema_survives"] = "PASS"
            with socket.socket(socket.AF_UNIX) as connection:
                connection.connect(str(uds))
                try:
                    connection.sendall(b"x" * (1024 * 1024 + 1) + b"\n")
                except BrokenPipeError:
                    pass  # Early close is the intended bounded-frame behavior.
            wait_for(lambda: collector.poll() is None, "oversized frame does not crash collector")
            send(uds, event("process_seen", "after-invalid-frame"))
            wait_for(lambda: count(db, "events", "process_seen", "after-invalid-frame") == 1, "collector recovers after bad frames")
            results["oversize_recovery"] = "PASS"

            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listen_port = listener.getsockname()[1]
            client = socket.create_connection(("127.0.0.1", listen_port))
            server_side, _ = listener.accept()
            sleeper = start(["sleep", "90"])
            agent = start([
                str(agent_bin), "--socket", str(uds), "--interval-ms", "250",
                "--watch", str(watched), "--auth-file", str(auth),
            ])
            time.sleep(1)
            watched.write_text("changed", encoding="utf-8")
            with auth.open("a", encoding="utf-8") as output:
                output.write("Dec 16 09:00:00 host sshd[123]: Failed password for invalid user fixture from 127.0.0.1 port 1234 ssh2\n")
                output.flush()
            wait_for(lambda: count(db, "events", "file_changed") > 0, "file changed event")
            results["file_change"] = "PASS"
            wait_for(lambda: deliveries, "local mock webhook receives alert")
            assert all(set(item) <= {"kind", "subject", "timestamp"} for item in deliveries)
            results["local_mock_delivery"] = "PASS"
            wait_for(lambda: count(db, "events", "ssh_auth_failure") > 0, "synthetic auth fixture")
            assert "Failed password" not in str(db_rows(db)), "raw auth log escaped into SQLite"
            results["auth_sanitized"] = "PASS"
            # Agent observations must be present in persistent storage. These are
            # real Linux /proc observations, not injected collector events.
            wait_for(lambda: subject_exists(db, "listener_seen", f":127.0.0.1:{listen_port}"), "real loopback listener")
            results["real_listener"] = "PASS"
            wait_for(lambda: subject_exists(db, "process_seen", f"{sleeper.pid}:sleep"), "real temporary process")
            results["real_process"] = "PASS"
            wait_for(lambda: count(db, "events", "connection_seen") > 0, "real loopback connection")
            results["real_connection"] = "PASS"
            server_side.close(); client.close(); listener.close()

            # Rule threshold: four failures stay below threshold; fifth alerts.
            for index in range(4):
                send(uds, event("ssh_auth_failure", "ssh-fixture"))
            wait_for(lambda: count(db, "events", "ssh_auth_failure", "ssh-fixture") == 4, "four SSH failures stored")
            assert count(db, "alerts", "ssh_failures", "ssh-fixture") == 0
            send(uds, event("ssh_auth_failure", "ssh-fixture"))
            wait_for(lambda: count(db, "alerts", "ssh_failures", "ssh-fixture") == 1, "fifth SSH failure alerts")
            results["ssh_threshold"] = "PASS"
            for index in range(5):
                send(uds, event("ssh_auth_failure", "ssh-fixture"))
            wait_for(lambda: count(db, "events", "ssh_auth_failure", "ssh-fixture") == 10, "all SSH failures counted")
            assert count(db, "alerts", "ssh_failures", "ssh-fixture") == 1
            results["ssh_suppression"] = "PASS"
            assert json.load(urlopen(panel + "/api/alerts", timeout=2))
            first = count(db, "events")
            file_changes = count(db, "events", "file_changed")
            stop(collector)
            watched.write_text("changed during collector outage", encoding="utf-8")
            time.sleep(0.7)
            assert agent.poll() is None, "agent crashed during collector outage"
            collector = start(collector_cmd)
            wait_for(lambda: urlopen(panel + "/health", timeout=1).status == 200, "collector restart")
            assert count(db, "events") >= first, "SQLite data missing after restart"
            wait_for(lambda: count(db, "events", "file_changed") > file_changes, "agent delivery after collector outage")
            results["collector_outage_recovery"] = "PASS"
            stop(agent)
            agent = start([
                str(agent_bin), "--socket", str(uds), "--interval-ms", "250",
                "--watch", str(watched), "--auth-file", str(auth),
            ])
            time.sleep(0.7)
            file_changes = count(db, "events", "file_changed")
            watched.write_text("changed after agent restart", encoding="utf-8")
            wait_for(lambda: count(db, "events", "file_changed") > file_changes, "agent restart observes change")
            results["agent_restart"] = "PASS"
            if shutil.which("journalctl") and shutil.which("systemd-cat"):
                stop(agent)
                prior = count(db, "events", "ssh_auth_failure", "127.0.0.1")
                agent = start([
                    str(agent_bin), "--socket", str(uds), "--interval-ms", "250",
                    "--auth-journal",
                ])
                time.sleep(1)
                subprocess.run(
                    ["systemd-cat", "-t", "sshd"],
                    input="Failed password for sentinel-fixture from 127.0.0.1 port 22\n",
                    text=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                wait_for(
                    lambda: count(db, "events", "ssh_auth_failure", "127.0.0.1") > prior,
                    "synthetic journald auth event",
                )
                assert "sentinel-fixture" not in str(db_rows(db)), "raw journal text escaped into SQLite"
                results["synthetic_auth_journal"] = "PASS"
            # Antigravity supplied the summary assertions; freeze the agent first
            # so API and SQLite counts cannot race during comparison.
            stop(agent)
            with urlopen(panel + "/api/summary", timeout=5) as response:
                assert response.status == 200
                summary = json.load(response)
            assert set(summary) == {"events", "alerts"}
            forbidden = {"subject", "raw", "raw_event", "event", "pid", "cmdline", "ts", "timestamp"}
            for bucket in ("events", "alerts"):
                assert isinstance(summary[bucket], dict)
                assert forbidden.isdisjoint(summary[bucket])
                assert all(isinstance(value, int) and not isinstance(value, bool) for value in summary[bucket].values())
            for kind in ("process_seen", "listener_seen", "connection_seen"):
                assert summary["events"].get(kind, 0) > 0
            with sqlite3.connect(db) as connection:
                expected_events = dict(connection.execute("SELECT kind,count(*) FROM events GROUP BY kind"))
                expected_alerts = dict(connection.execute("SELECT kind,count(*) FROM alerts GROUP BY kind"))
            assert summary == {"events": expected_events, "alerts": expected_alerts}
            results["summary_api"] = "PASS"
            results["sqlite_restart"] = "PASS"
            results["panel_local"] = "PASS"
            assert not list(directory.glob("*.jsonl")), "export ran without explicit request"
            results["export_default_off"] = "PASS"
            json_export = directory / "export.jsonl"
            subprocess.run([
                str(exporter_bin), "--db", str(db), "--format", "json",
                "--output", str(json_export),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            assert json_export.stat().st_mode & 0o777 == 0o600
            lines = [json.loads(line) for line in json_export.read_text().splitlines()]
            assert lines and "Failed password" not in str(lines)
            results["explicit_json_export"] = "PASS"
            syslog_export = directory / "export.syslog"
            subprocess.run([
                str(exporter_bin), "--db", str(db), "--format", "syslog",
                "--output", str(syslog_export),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            assert syslog_export.stat().st_mode & 0o777 == 0o600
            assert syslog_export.stat().st_size > 0
            assert "Failed password" not in syslog_export.read_text()
            results["explicit_syslog_export"] = "PASS"
            # Exercise retention and opt-in target rules in a running collector,
            # using only the already isolated fixture database.
            stop(collector)
            collector = start(collector_cmd + ["--max-events", "128", "--max-alerts", "128",
                                                "--allowed-remote", "127.0.0.1"])
            wait_for(lambda: urlopen(panel + "/health", timeout=1).status == 200, "limited collector restart")
            allowed = event("connection_seen", "connection:tcp:127.0.0.1:42")
            allowed["details"] = {"remote_addr": "127.0.0.1", "remote_port": "42"}
            send(uds, allowed)
            assert count(db, "alerts", "unexpected_connection") == 0
            unexpected = event("connection_seen", "connection:tcp:127.0.0.2:42")
            unexpected["details"] = {"remote_addr": "127.0.0.2", "remote_port": "42"}
            send(uds, unexpected)
            send(uds, unexpected)
            assert count(db, "alerts", "unexpected_connection") == 1
            results["allowed_remote_policy"] = "PASS"
            for index in range(512):
                send(uds, event("file_changed", f"retention-fixture-{index}"))
            assert count(db, "events") <= 255
            assert count(db, "alerts") <= 255
            with sqlite3.connect(db) as connection:
                assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            results["bounded_retention_live"] = "PASS"
        finally:
            for process in (agent, collector, sleeper):
                stop(process)
            mock.shutdown()
            mock.server_close()
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
