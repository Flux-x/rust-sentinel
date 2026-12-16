use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

const MAX_LINE: usize = 4096;
const KINDS: &[&str] = &[
    "process_seen",
    "listener_seen",
    "connection_seen",
    "file_changed",
    "ssh_auth_failure",
];
const DETAIL_KEYS: &[&str] = &[
    "pid",
    "exe",
    "protocol",
    "local_addr",
    "local_port",
    "remote_addr",
    "remote_port",
    "sha256",
    "auth_method",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    schema_version: u32,
    timestamp: String,
    source: String,
    kind: String,
    subject: String,
    details: BTreeMap<String, String>,
}

fn validate(line: &str) -> Result<Event, String> {
    if line.len() > MAX_LINE {
        return Err("event too large".into());
    }
    let e: Event = serde_json::from_str(line).map_err(|_| "invalid event JSON or schema")?;
    if e.schema_version != 1
        || !KINDS.contains(&e.kind.as_str())
        || !["agent", "synthetic"].contains(&e.source.as_str())
    {
        return Err("unsupported event version, kind or source".into());
    }
    let ts = DateTime::parse_from_rfc3339(&e.timestamp).map_err(|_| "invalid timestamp")?;
    let drift = (Utc::now().timestamp() - ts.timestamp()).abs();
    if drift > 300 {
        return Err("timestamp outside five-minute window".into());
    }
    if e.subject.is_empty() || e.subject.len() > 160 || e.subject.chars().any(|c| c.is_control()) {
        return Err("invalid subject".into());
    }
    if e.details.len() > 16
        || e.details.iter().any(|(k, v)| {
            !DETAIL_KEYS.contains(&k.as_str()) || v.len() > 160 || v.chars().any(|c| c.is_control())
        })
    {
        return Err("invalid detail keys or values".into());
    }
    Ok(e)
}

fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, source TEXT NOT NULL, details_json TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS events_window ON events(kind, subject, ts);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, count INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS alerts_window ON alerts(kind, subject, ts);")?;
    Ok(db)
}

fn record(db: &Connection, e: &Event) -> rusqlite::Result<bool> {
    let now = Utc::now().timestamp();
    let rule_subject = if e.kind == "ssh_auth_failure" {
        e.details
            .get("remote_addr")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&e.subject)
    } else {
        &e.subject
    };
    let previous: i64 = db.query_row(
        "SELECT count(*) FROM events WHERE kind=?1 AND subject=?2",
        params![e.kind, rule_subject],
        |r| r.get(0),
    )?;
    db.execute(
        "INSERT INTO events(ts,kind,subject,source,details_json) VALUES(?1,?2,?3,?4,?5)",
        params![
            now,
            e.kind,
            rule_subject,
            e.source,
            serde_json::to_string(&e.details).unwrap_or_default()
        ],
    )?;
    let (alert_kind, count) = match e.kind.as_str() {
        "listener_seen" if previous == 0 => ("new_listener", 1),
        "connection_seen" if previous == 0 => ("new_connection", 1),
        "file_changed" => ("file_changed", 1),
        "ssh_auth_failure" => {
            let count: i64 = db.query_row("SELECT count(*) FROM events WHERE kind='ssh_auth_failure' AND subject=?1 AND ts>=?2", params![rule_subject, now - 60], |r| r.get(0))?;
            if count < 5 {
                return Ok(false);
            }
            ("ssh_failures", count)
        }
        _ => return Ok(false),
    };
    let last: Option<i64> = db.query_row(
        "SELECT max(ts) FROM alerts WHERE kind=?1 AND subject=?2",
        params![alert_kind, rule_subject],
        |r| r.get(0),
    )?;
    if last.is_some_and(|ts| now - ts < 60) {
        return Ok(false);
    }
    db.execute(
        "INSERT INTO alerts(ts,kind,subject,count) VALUES(?1,?2,?3,?4)",
        params![now, alert_kind, rule_subject, count],
    )?;
    Ok(true)
}

fn read_frame(reader: &mut BufReader<UnixStream>) -> std::io::Result<Option<Vec<u8>>> {
    let mut frame = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok((!frame.is_empty()).then_some(frame));
        }
        let part = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(chunk.len());
        if frame.len() + part > MAX_LINE + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        let finished = chunk[part - 1] == b'\n';
        frame.extend_from_slice(&chunk[..part]);
        reader.consume(part);
        if finished {
            return Ok(Some(frame));
        }
    }
}

fn deliver_mock(addr: &str, e: &Event) {
    if let Ok(mut stream) = TcpStream::connect_timeout(
        &addr.parse().expect("validated loopback address"),
        Duration::from_secs(1),
    ) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        let body = json!({"kind":e.kind,"subject":e.subject,"timestamp":e.timestamp}).to_string();
        let request = format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = stream.write_all(request.as_bytes());
    }
}

fn handle_client(stream: UnixStream, db: Arc<Mutex<Connection>>, webhook: Option<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    loop {
        let bytes = match read_frame(&mut reader) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break,
            Err(_) => {
                let _ = writer.write_all(b"{\"ok\":false,\"error\":\"event too large\"}\n");
                break;
            }
        };
        let response = match std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| validate(s.trim_end()).ok())
        {
            Some(e) => {
                let result = match db.lock() {
                    Ok(g) => record(&g, &e).map_err(|_| ()),
                    Err(_) => Err(()),
                };
                match result {
                    Ok(alert) => {
                        if alert {
                            if let Some(addr) = &webhook {
                                deliver_mock(addr, &e);
                            }
                        }
                        json!({"ok":true,"alert":alert})
                    }
                    Err(_) => json!({"ok":false,"error":"storage failure"}),
                }
            }
            None => json!({"ok":false,"error":"invalid event"}),
        };
        if writeln!(writer, "{response}").is_err() {
            break;
        }
    }
}

fn same_uid_peer(stream: &UnixStream) -> bool {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut size,
        )
    };
    result == 0
        && size as usize == std::mem::size_of::<libc::ucred>()
        && credentials.uid == unsafe { libc::geteuid() }
}

fn panel_response(mut stream: TcpStream, db: &Arc<Mutex<Connection>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 1024];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return,
    };
    let request = String::from_utf8_lossy(&buf[..n]);
    let (status, body, content_type) = if request.starts_with("GET /health ") {
        ("200 OK", json!({"ok":true}), "application/json")
    } else if request.starts_with("GET /api/summary ") {
        // Antigravity supplied the grouped-count query; adapted to this HTTP dispatcher.
        let summary: Result<Value, ()> = (|| {
            let conn = db.lock().map_err(|_| ())?;
            let count_by_kind = |sql: &str| -> rusqlite::Result<BTreeMap<String, i64>> {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?;
                let mut counts = BTreeMap::new();
                for row in rows {
                    let (kind, count) = row?;
                    counts.insert(kind, count);
                }
                Ok(counts)
            };
            let events = count_by_kind(
                "SELECT kind, COUNT(*) FROM events GROUP BY kind ORDER BY kind LIMIT 100",
            )
            .map_err(|_| ())?;
            let alerts = count_by_kind(
                "SELECT kind, COUNT(*) FROM alerts GROUP BY kind ORDER BY kind LIMIT 100",
            )
            .map_err(|_| ())?;
            Ok(json!({"events": events, "alerts": alerts}))
        })();
        match summary {
            Ok(body) => ("200 OK", body, "application/json"),
            Err(()) => (
                "503 Service Unavailable",
                json!({"error":"database unavailable"}),
                "application/json",
            ),
        }
    } else if request.starts_with("GET /api/alerts ") {
        let mut alerts = Vec::<Value>::new();
        if let Ok(db) = db.lock() {
            if let Ok(mut stmt) =
                db.prepare("SELECT ts,kind,subject,count FROM alerts ORDER BY id DESC LIMIT 100")
            {
                if let Ok(rows) = stmt.query_map([], |r| Ok(json!({"ts":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,"subject":r.get::<_,String>(2)?,"count":r.get::<_,i64>(3)?}))) {
                    for row in rows.flatten() { alerts.push(row); }
                }
            }
        }
        ("200 OK", json!(alerts), "application/json")
    } else if request.starts_with("GET /api/events ") {
        let mut events = Vec::<Value>::new();
        if let Ok(db) = db.lock() {
            if let Ok(mut stmt) = db.prepare(
                "SELECT ts,kind,subject,source,details_json FROM events ORDER BY id DESC LIMIT 100",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    let details: String = r.get(4)?;
                    Ok(json!({"ts":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,"subject":r.get::<_,String>(2)?,"source":r.get::<_,String>(3)?,"details":serde_json::from_str::<Value>(&details).unwrap_or(json!({}))}))
                }) { for row in rows.flatten() { events.push(row); } }
            }
        }
        ("200 OK", json!(events), "application/json")
    } else if request.starts_with("GET / ") {
        let html = "<!doctype html><meta charset=utf-8><title>Rust Sentinel</title><style>body{font:16px system-ui;max-width:950px;margin:3rem auto;background:#101722;color:#e8eef5}h1{color:#8fdbca}pre{white-space:pre-wrap;background:#202b39;padding:1rem;border-radius:8px}</style><h1>Rust Sentinel</h1><h2>Summary by kind</h2><pre id=summary>Loading</pre><h2>Alerts</h2><pre id=alerts>Loading</pre><h2>Recent events</h2><pre id=events>Loading</pre><script>for(const name of ['summary','alerts','events'])fetch('/api/'+name).then(r=>r.json()).then(x=>document.getElementById(name).textContent=JSON.stringify(x,null,2))</script>";
        let header = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", html.len());
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(html.as_bytes());
        return;
    } else {
        (
            "404 Not Found",
            json!({"error":"not found"}),
            "application/json",
        )
    };
    let body = body.to_string();
    let header = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut socket = PathBuf::from(format!("/tmp/rust-sentinel-{}.sock", unsafe {
        libc::geteuid()
    }));
    let mut db_path = PathBuf::from("sentinel.sqlite3");
    let mut panel = String::from("127.0.0.1:8787");
    let mut webhook: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match arg.as_str() {
            "--socket" => socket = value.into(),
            "--db" => db_path = value.into(),
            "--panel" => panel = value,
            "--webhook" => webhook = Some(value),
            _ => return Err(format!("unknown option: {arg}").into()),
        }
    }
    if !panel.starts_with("127.0.0.1:") && !panel.starts_with("[::1]:") {
        return Err("panel must bind loopback".into());
    }
    if let Some(addr) = &webhook {
        if !addr.starts_with("127.0.0.1:") || addr.parse::<std::net::SocketAddr>().is_err() {
            return Err("webhook must be 127.0.0.1:PORT".into());
        }
    }
    if fs::symlink_metadata(&socket).is_ok() {
        if UnixStream::connect(&socket).is_ok() {
            return Err("socket already in use".into());
        }
        let metadata = fs::symlink_metadata(&socket)?;
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
            return Err("refusing unsafe stale socket".into());
        }
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    let mut permissions = fs::metadata(&socket)?.permissions();
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o600);
    fs::set_permissions(&socket, permissions)?;
    let db = Arc::new(Mutex::new(open_db(&db_path)?));
    let http = TcpListener::bind(&panel)?;
    let panel_db = db.clone();
    thread::spawn(move || {
        for conn in http.incoming().flatten() {
            panel_response(conn, &panel_db);
        }
    });
    eprintln!(
        "sentinel-collector ready socket={} panel={panel}",
        socket.display()
    );
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming().flatten() {
        if !same_uid_peer(&conn) {
            continue;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= 32 {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let db = db.clone();
        let webhook = webhook.clone();
        let active = active.clone();
        thread::spawn(move || {
            handle_client(conn, db, webhook);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_raw_and_oversized() {
        let base = json!({"schema_version":1,"timestamp":Utc::now().to_rfc3339(),"source":"synthetic","kind":"ssh_auth_failure","subject":"127.0.0.1","details":{"raw":"secret"}});
        assert!(validate(&base.to_string()).is_err());
        assert!(validate(&"x".repeat(MAX_LINE + 1)).is_err());
    }
    #[test]
    fn ssh_threshold_and_suppression() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,subject TEXT,source TEXT,details_json TEXT);CREATE TABLE alerts(id INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,subject TEXT,count INTEGER);").unwrap();
        let event = Event {
            schema_version: 1,
            timestamp: Utc::now().to_rfc3339(),
            source: "synthetic".into(),
            kind: "ssh_auth_failure".into(),
            subject: "test".into(),
            details: BTreeMap::new(),
        };
        for _ in 0..4 {
            assert!(!record(&db, &event).unwrap());
        }
        assert!(record(&db, &event).unwrap());
        assert!(!record(&db, &event).unwrap());
    }
}
