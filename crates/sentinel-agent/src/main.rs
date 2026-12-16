#![cfg(target_os = "linux")]

use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Default)]
struct Config {
    socket: PathBuf,
    interval_ms: u64,
    watches: Vec<PathBuf>,
    auth_file: Option<PathBuf>,
    auth_journal: bool,
    once: bool,
}

fn config() -> Result<Config, String> {
    let mut cfg = Config {
        interval_ms: 1000,
        ..Default::default()
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => cfg.socket = PathBuf::from(args.next().ok_or("missing --socket value")?),
            "--interval-ms" => {
                cfg.interval_ms = args
                    .next()
                    .ok_or("missing --interval-ms value")?
                    .parse()
                    .map_err(|_| "invalid interval")?
            }
            "--watch" => cfg
                .watches
                .push(PathBuf::from(args.next().ok_or("missing --watch value")?)),
            "--auth-file" => {
                cfg.auth_file = Some(PathBuf::from(
                    args.next().ok_or("missing --auth-file value")?,
                ))
            }
            "--auth-journal" => cfg.auth_journal = true,
            "--once" => cfg.once = true,
            "--help" | "-h" => {
                println!("sentinel-agent --socket PATH [--interval-ms N] [--watch PATH ...] [--auth-file PATH | --auth-journal] [--once]");
                std::process::exit(0);
            }
            _ => return Err(format!("unknown option: {arg}")),
        }
    }
    if cfg.socket.as_os_str().is_empty() {
        return Err("--socket is required".into());
    }
    if cfg.interval_ms < 100 {
        return Err("--interval-ms must be >= 100".into());
    }
    if cfg.auth_journal && cfg.auth_file.is_some() {
        return Err("choose --auth-file or --auth-journal".into());
    }
    if !cfg.auth_journal && cfg.auth_file.is_none() && Path::new("/var/log/auth.log").exists() {
        cfg.auth_file = Some(PathBuf::from("/var/log/auth.log"));
    }
    Ok(cfg)
}

fn event(kind: &str, subject: &str, details: Value) -> Value {
    json!({"schema_version":1,"timestamp":Utc::now().to_rfc3339(),"source":"agent","kind":kind,"subject":subject,"details":details})
}

fn send(socket: &Path, value: &Value) -> std::io::Result<()> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(value.to_string().as_bytes())?;
    stream.write_all(b"\n")?;
    read_ack(&mut stream)
}

fn read_ack(stream: &mut impl Read) -> std::io::Result<()> {
    let mut bytes = Vec::with_capacity(64);
    for _ in 0..256 {
        let mut byte = [0u8; 1];
        if stream.read(&mut byte)? == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        if byte[0] == b'\n' {
            let response: Value = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
            if response.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(());
            }
            return Err(std::io::Error::other("collector rejected event"));
        }
        bytes.push(byte[0]);
    }
    Err(std::io::Error::other("collector acknowledgement too large"))
}

fn processes() -> BTreeMap<String, Value> {
    let mut found = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else { continue };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        let name = comm.trim();
        if name.is_empty() {
            continue;
        }
        let key = format!("{pid}:{name}");
        found.insert(key, json!({"pid":pid,"exe":name}));
    }
    found
}

fn parse_addr(hex: &str) -> Option<String> {
    let (host, port) = hex.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if host.len() == 8 {
        let bytes = (0..4)
            .map(|i| u8::from_str_radix(&host[i * 2..i * 2 + 2], 16).ok())
            .collect::<Option<Vec<_>>>()?;
        format!("{}.{}.{}.{}", bytes[3], bytes[2], bytes[1], bytes[0])
    } else if host.len() == 32 {
        // /proc/net/tcp6 encodes each 32-bit word little endian.
        let mut words = Vec::new();
        for chunk in host.as_bytes().chunks(8) {
            let s = std::str::from_utf8(chunk).ok()?;
            let n = u32::from_str_radix(s, 16).ok()?;
            words.extend_from_slice(&n.to_le_bytes());
        }
        let parts: Vec<_> = words
            .chunks(2)
            .map(|p| format!("{:x}", u16::from_be_bytes([p[0], p[1]])))
            .collect();
        parts.join(":")
    } else {
        return None;
    };
    Some(format!("{ip}:{port}"))
}

fn sockets() -> BTreeMap<String, (String, Value)> {
    let mut found = BTreeMap::new();
    for (proto, path) in [
        ("tcp", "/proc/net/tcp"),
        ("tcp6", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp6", "/proc/net/udp6"),
    ] {
        let Ok(contents) = fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let (Some(local), Some(remote)) = (parse_addr(cols[1]), parse_addr(cols[2])) else {
                continue;
            };
            let state = cols[3];
            let listener = state == "0A" || (proto.starts_with("udp") && remote.ends_with(":0"));
            if !listener && state != "01" {
                continue;
            }
            let kind = if listener {
                "listener_seen"
            } else {
                "connection_seen"
            };
            let subject = socket_subject(proto, &local, &remote, listener);
            let (local_addr, local_port) = local.rsplit_once(':').unwrap_or(("", ""));
            let (remote_addr, remote_port) = remote.rsplit_once(':').unwrap_or(("", ""));
            let details = json!({"protocol":proto,"local_addr":local_addr,"local_port":local_port,"remote_addr":remote_addr,"remote_port":remote_port});
            found.insert(subject, (kind.into(), details));
        }
    }
    found
}

fn socket_subject(proto: &str, local: &str, remote: &str, listener: bool) -> String {
    if listener {
        format!("{proto}:{local}")
    } else {
        format!("connection:{proto}:{remote}")
    }
}

fn digest_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn auth_failure(line: &str) -> Option<Value> {
    if !line.contains("sshd") {
        return None;
    }
    let reason = if line.contains("Failed password") {
        "failed_password"
    } else if line.contains("Invalid user") {
        "invalid_user"
    } else if line.contains("authentication failure") {
        "authentication_failure"
    } else {
        return None;
    };
    // Keep only the address token; never forward usernames or the raw line.
    let remote = line
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find_map(|pair| {
            if pair[0] == "from" {
                Some(pair[1])
            } else {
                None
            }
        })
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or("unknown");
    Some(event(
        "ssh_auth_failure",
        "sshd",
        json!({"auth_method":reason,"remote_addr":remote}),
    ))
}

fn read_auth_append(path: &Path, offset: &mut u64) -> std::io::Result<Vec<Value>> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len < *offset {
        *offset = 0;
    }
    file.seek(SeekFrom::Start(*offset))?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut bytes)?;
    // Do not advance past an incomplete line.
    let complete = bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    if complete == 0 && bytes.len() == 1024 * 1024 {
        *offset += bytes.len() as u64;
        return Ok(Vec::new());
    }
    *offset += complete as u64;
    let text = String::from_utf8_lossy(&bytes[..complete]);
    Ok(text.lines().filter_map(auth_failure).collect())
}

fn journal_cursor_line(line: &str) -> Option<String> {
    let value: Value = serde_json::from_str(line).ok()?;
    let cursor = value.get("__CURSOR")?.as_str()?;
    if cursor.len() > 256
        || !cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b";=:_-.".contains(&b))
    {
        return None;
    }
    Some(cursor.to_owned())
}

fn journal_auth_line(line: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(line).ok()?;
    let message = value.get("MESSAGE")?.as_str()?;
    auth_failure(&format!("sshd: {message}"))
}

fn journal_run(args: &[&str]) -> std::io::Result<String> {
    let mut child = Command::new("timeout")
        .args(["-k", "1s", "3s", "journalctl"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(std::io::Error::other("journal output exceeds 1 MiB"));
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "journalctl status {}",
            status
        )));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn journal_latest_cursor() -> std::io::Result<Option<String>> {
    let output = journal_run(&[
        "--no-pager",
        "--quiet",
        "-o",
        "json",
        "-n",
        "1",
        "--output-fields=__CURSOR",
    ])?;
    Ok(output.lines().find_map(journal_cursor_line))
}

fn journal_auth_events(cursor: &mut Option<String>) -> std::io::Result<Vec<Value>> {
    let mut args = vec![
        "--no-pager",
        "--quiet",
        "-o",
        "json",
        "-t",
        "sshd",
        "-n",
        "+512",
        "--output-fields=MESSAGE,__CURSOR",
    ];
    if let Some(after) = cursor.as_deref() {
        args.extend(["--after-cursor", after]);
    } else {
        // A journal with no cursor at startup is empty. Limit the fallback to fresh events.
        args.extend(["--since", "now"]);
    }
    let output = journal_run(&args)?;
    let mut events = Vec::new();
    for line in output.lines() {
        if let Some(next) = journal_cursor_line(line) {
            *cursor = Some(next);
        }
        if let Some(event) = journal_auth_line(line) {
            events.push(event);
        }
    }
    Ok(events)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = config()?;
    let mut old_processes = HashSet::new();
    let mut old_sockets = HashSet::new();
    let mut old_hashes: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut pending_auth = Vec::new();
    let mut auth_offset = cfg
        .auth_file
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let mut journal_cursor = if cfg.auth_journal {
        journal_latest_cursor()?
    } else {
        None
    };
    loop {
        let current_processes = processes();
        old_processes.retain(|subject| current_processes.contains_key(subject));
        for (subject, details) in &current_processes {
            if !old_processes.contains(subject) {
                match send(
                    &cfg.socket,
                    &event("process_seen", subject, details.clone()),
                ) {
                    Ok(()) => {
                        old_processes.insert(subject.clone());
                    }
                    Err(e) => eprintln!("agent send: {e}"),
                }
            }
        }
        let current_sockets = sockets();
        old_sockets.retain(|subject| current_sockets.contains_key(subject));
        for (subject, (kind, details)) in &current_sockets {
            if !old_sockets.contains(subject) {
                match send(&cfg.socket, &event(kind, subject, details.clone())) {
                    Ok(()) => {
                        old_sockets.insert(subject.clone());
                    }
                    Err(e) => eprintln!("agent send: {e}"),
                }
            }
        }
        for path in &cfg.watches {
            let hash = digest_file(path).ok();
            if let Some(previous) = old_hashes.get(path) {
                if previous != &hash {
                    let details = json!({"sha256":hash.clone().unwrap_or_default()});
                    match send(
                        &cfg.socket,
                        &event("file_changed", &path.to_string_lossy(), details),
                    ) {
                        Ok(()) => {
                            old_hashes.insert(path.clone(), hash.clone());
                        }
                        Err(e) => eprintln!("agent send: {e}"),
                    }
                }
            } else {
                old_hashes.insert(path.clone(), hash.clone());
            }
        }
        if let Some(path) = &cfg.auth_file {
            match read_auth_append(path, &mut auth_offset) {
                Ok(events) => pending_auth.extend(events),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("auth read: {e}"),
            }
        }
        if cfg.auth_journal {
            match journal_auth_events(&mut journal_cursor) {
                Ok(events) => pending_auth.extend(events),
                Err(e) => eprintln!("journal read: {e}"),
            }
        }
        let mut delivered = 0;
        for value in &pending_auth {
            match send(&cfg.socket, value) {
                Ok(()) => delivered += 1,
                Err(e) => {
                    eprintln!("agent send: {e}");
                    break;
                }
            }
        }
        pending_auth.drain(..delivered);
        if pending_auth.len() > 4096 {
            eprintln!("agent auth queue full; dropping oldest summaries");
            pending_auth.drain(..pending_auth.len() - 4096);
        }
        if cfg.once {
            break;
        }
        thread::sleep(Duration::from_millis(cfg.interval_ms));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_does_not_emit_username_or_raw_text() {
        let e = auth_failure("sshd[10]: Failed password for alice from 127.0.0.1 port 42").unwrap();
        let s = e.to_string();
        assert!(s.contains("failed_password"));
        assert!(!s.contains("alice"));
        assert!(!s.contains("Failed password"));
    }
    #[test]
    fn ignores_unrelated_auth_lines() {
        assert!(auth_failure("sudo: alice session opened").is_none());
    }
    #[test]
    fn parses_ipv4_proc_addr() {
        assert_eq!(parse_addr("0100007F:1F90").unwrap(), "127.0.0.1:8080");
    }
    #[test]
    fn auth_ignores_unfinished_line_until_completed() {
        let path = std::env::temp_dir().join(format!("sentinel-auth-{}", std::process::id()));
        fs::write(&path, "sshd: Failed password for alice from 127.0.0.1").unwrap();
        let mut offset = 0;
        assert!(read_auth_append(&path, &mut offset).unwrap().is_empty());
        assert_eq!(offset, 0);
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b" port 22\n").unwrap();
        assert_eq!(read_auth_append(&path, &mut offset).unwrap().len(), 1);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn journal_message_is_sanitized() {
        let line = r#"{"MESSAGE":"Failed password for secret-user from 127.0.0.1 port 22","__CURSOR":"s=abc;i=1"}"#;
        assert_eq!(journal_cursor_line(line).as_deref(), Some("s=abc;i=1"));
        let summary = journal_auth_line(line).unwrap().to_string();
        assert!(summary.contains("failed_password"));
        assert!(summary.contains("127.0.0.1"));
        assert!(!summary.contains("secret-user"));
        assert!(!summary.contains("Failed password"));
    }
    #[test]
    fn rejects_invalid_journal_cursor() {
        assert!(journal_cursor_line(r#"{"__CURSOR":"bad cursor"}"#).is_none());
    }
    #[test]
    fn delivery_requires_positive_collector_ack() {
        assert!(read_ack(&mut std::io::Cursor::new(b"{\"ok\":true}\n")).is_ok());
        assert!(read_ack(&mut std::io::Cursor::new(b"{\"ok\":false}\n")).is_err());
        assert!(read_ack(&mut std::io::Cursor::new(b"{\"ok\":true}")).is_err());
        assert!(read_ack(&mut std::io::Cursor::new(vec![b'x'; 300])).is_err());
    }
    #[test]
    fn rejected_event_is_not_counted_as_delivered() {
        use std::os::unix::net::UnixListener;
        let socket =
            std::env::temp_dir().join(format!("sentinel-agent-ack-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut byte = [0u8; 1];
            while peer.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {}
            peer.write_all(b"{\"ok\":false,\"error\":\"storage failure\"}\n")
                .unwrap();
        });
        assert!(send(
            &socket,
            &event("process_seen", "1:init", json!({"pid":"1","exe":"init"}))
        )
        .is_err());
        server.join().unwrap();
        fs::remove_file(socket).unwrap();
    }
    #[test]
    fn loopback_listener_and_connection_have_distinct_keys() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let found = sockets();
        let listen_key = format!("tcp:{addr}");
        let connection_key = format!("connection:tcp:{addr}");
        assert_eq!(
            found.get(&listen_key).map(|(kind, _)| kind.as_str()),
            Some("listener_seen")
        );
        assert_eq!(
            found.get(&connection_key).map(|(kind, _)| kind.as_str()),
            Some("connection_seen")
        );
        drop((client, server, listener));
    }
}
