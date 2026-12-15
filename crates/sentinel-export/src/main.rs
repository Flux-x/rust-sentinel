use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

fn safe_field(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect()
}

fn safe_details(raw: &str) -> Value {
    const KEYS: &[&str] = &[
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
    let parsed: Value = serde_json::from_str(raw).unwrap_or(json!({}));
    let mut clean = serde_json::Map::new();
    if let Some(fields) = parsed.as_object() {
        for (key, value) in fields {
            if KEYS.contains(&key.as_str()) {
                if let Some(value) = value.as_str() {
                    clean.insert(key.clone(), Value::String(safe_field(value)));
                }
            }
        }
    }
    Value::Object(clean)
}

fn export(
    db: &Connection,
    format: &str,
    writer: &mut impl Write,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut count = 0;
    let mut events = db.prepare(
        "SELECT ts,kind,subject,source,details_json FROM events ORDER BY id LIMIT 10000",
    )?;
    let rows = events.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    for row in rows {
        let (ts, kind, subject, source, details_json) = row?;
        let kind = safe_field(&kind);
        let subject = safe_field(&subject);
        let source = safe_field(&source);
        let details = safe_details(&details_json);
        match format {
            "json" => writeln!(writer, "{}", json!({"type":"event","ts":ts,"kind":kind,"subject":subject,"source":source,"details":details}))?,
            "syslog" => writeln!(writer, "<134>1 - localhost rust-sentinel - event - ts={ts} kind={kind} subject={subject} source={source}")?,
            _ => unreachable!(),
        }
        count += 1;
    }
    let mut alerts =
        db.prepare("SELECT ts,kind,subject,count FROM alerts ORDER BY id LIMIT 10000")?;
    let rows = alerts.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    for row in rows {
        let (ts, kind, subject, occurrences) = row?;
        let kind = safe_field(&kind);
        let subject = safe_field(&subject);
        match format {
            "json" => writeln!(writer, "{}", json!({"type":"alert","ts":ts,"kind":kind,"subject":subject,"count":occurrences}))?,
            "syslog" => writeln!(writer, "<132>1 - localhost rust-sentinel - alert - ts={ts} kind={kind} subject={subject} count={occurrences}")?,
            _ => unreachable!(),
        }
        count += 1;
    }
    Ok(count)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut db_path: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut format: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match arg.as_str() {
            "--db" => db_path = Some(value.into()),
            "--output" => output = Some(value.into()),
            "--format" => format = Some(value),
            _ => return Err(format!("unknown option: {arg}").into()),
        }
    }
    let db_path = db_path.ok_or("required --db")?;
    let output = output.ok_or("required --output")?;
    let format = format.ok_or("required --format")?;
    if format != "json" && format != "syslog" {
        return Err("format must be json or syslog".into());
    }
    if !db_path.is_file() {
        return Err("database file does not exist".into());
    }
    let db = Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&output)?;
    let mut writer = BufWriter::new(file);
    let count = export(&db, &format, &mut writer)?;
    writer.flush()?;
    eprintln!("exported {count} records to {}", output.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_sanitized_local_records() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE events(id INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,subject TEXT,source TEXT,details_json TEXT);CREATE TABLE alerts(id INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,subject TEXT,count INTEGER);").unwrap();
        db.execute("INSERT INTO events(ts,kind,subject,source,details_json) VALUES(1,'file_changed','watched','agent','{\"sha256\":\"abc\"}')", []).unwrap();
        db.execute(
            "INSERT INTO alerts(ts,kind,subject,count) VALUES(1,'file_changed','watched',1)",
            [],
        )
        .unwrap();
        let mut out = Vec::new();
        assert_eq!(export(&db, "json", &mut out).unwrap(), 2);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"type\":\"event\""));
        assert!(text.contains("\"type\":\"alert\""));
        assert_eq!(safe_field("x\ny"), "xy");
    }
}
