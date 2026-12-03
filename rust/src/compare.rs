//! The crate against the Go package's own answers, recorded by compare_record_test.go
//! into compare/cases.jsonl (NAS_ADMIN_RECORD=1 go test -run TestRecordForRust .), checked
//! on every `cargo test`. Strings are hex; an error is "error: " and Go's text.

use super::*;

#[derive(serde::Deserialize)]
struct Case {
    op: String,
    #[serde(rename = "in", deserialize_with = "nullable")]
    input: Vec<String>,
    #[serde(default)]
    n: usize,
    out: String,
}

/// A Go nil slice, written null, as empty.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(<Option<Vec<String>> as serde::Deserialize>::deserialize(d)?.unwrap_or_default())
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text(s: &str) -> String {
    String::from_utf8(unhex(s)).unwrap()
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

fn err_text(e: Error) -> String {
    format!("error: {e}")
}

fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 14695981039346656037;
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(1099511628211);
    }
    format!("{}:{h:016x}", b.len())
}

#[test]
fn compare_with_go() {
    let file = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../compare/cases.jsonl"
    ))
    .unwrap();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut fails = Vec::new();
    let mut unrepresentable = 0;
    for line in file.lines() {
        let c: Case = serde_json::from_str(line).unwrap();
        // These take Rust strings, which can't hold Go text that isn't UTF-8.
        let strings = matches!(c.op.as_str(), "params" | "has_host" | "encode" | "quote");
        if strings
            && c.input
                .iter()
                .any(|s| std::str::from_utf8(&unhex(s)).is_err())
        {
            unrepresentable += 1;
            continue;
        }
        let got = match c.op.as_str() {
            "clean" => {
                let mut out = Vec::new();
                clean(io::Cursor::new(unhex(&c.input[0])), &mut out);
                hx(&out)
            }
            "clean_long" => {
                let mut input = vec![b'x'; c.n];
                input.extend(unhex(&c.input[0]));
                let mut out = Vec::new();
                clean(io::Cursor::new(input), &mut out);
                fnv(&out)
            }
            "params" => {
                // A Go argument that isn't UTF-8 can't be a Rust String: none are made.
                let args: Vec<String> = c
                    .input
                    .iter()
                    .map(|a| String::from_utf8_lossy(&unhex(a)).into_owned())
                    .collect();
                match parse_params(&args) {
                    Ok(m) => {
                        let mut kv: Vec<String> = m
                            .iter()
                            .map(|(k, v)| format!("{}={}", hx(k.as_bytes()), hx(v.as_bytes())))
                            .collect();
                        kv.sort();
                        kv.join(",")
                    }
                    Err(e) => err_text(e),
                }
            }
            "has_host" => has_host(
                &String::from_utf8_lossy(&unhex(&c.input[0])),
                &text(&c.input[1]),
            )
            .to_string(),
            "password" => {
                let answer = unhex(&c.input[0]);
                let read_err = c.input[1].clone();
                let r = password_with(|path, out| {
                    if path != "secret/data/nas/automation" {
                        return Err(format!("asked for {path}").into());
                    }
                    out.extend_from_slice(&answer);
                    if read_err.is_empty() {
                        Ok(())
                    } else {
                        Err(read_err.clone().into())
                    }
                });
                match r {
                    Ok(pw) => hx(pw.as_bytes()),
                    Err(e) => err_text(e),
                }
            }
            "encode" => {
                let v: Vec<(String, String)> = c
                    .input
                    .chunks(2)
                    .map(|p| {
                        (
                            String::from_utf8_lossy(&unhex(&p[0])).into_owned(),
                            String::from_utf8_lossy(&unhex(&p[1])).into_owned(),
                        )
                    })
                    .collect();
                // url.Values.Set: a later value for a key replaces the earlier.
                let mut m: Vec<(String, String)> = Vec::new();
                for (k, x) in v {
                    match m.iter_mut().find(|(key, _)| *key == k) {
                        Some(e) => e.1 = x,
                        None => m.push((k, x)),
                    }
                }
                encode(m.iter().map(|(k, x)| (k.as_str(), x.as_str())))
            }
            "login_answer" => match login_answer(&unhex(&c.input[0])) {
                Ok((sid, token)) => format!("{},{}", hx(sid.as_bytes()), hx(token.as_bytes())),
                Err(e) => err_text(e),
            },
            "call_answer" => match call_answer(&unhex(&c.input[0])) {
                Ok(raw) => hx(&raw),
                Err(e) => err_text(e),
            },
            "quote" => quote(&String::from_utf8_lossy(&unhex(&c.input[0]))),
            op => panic!("unknown op {op}"),
        };
        *counts.entry(c.op.clone()).or_default() += 1;
        if got != c.out {
            fails.push(format!(
                "{} {:?} n={}: Go {:?}, Rust {:?}",
                c.op, c.input, c.n, c.out, got
            ));
        }
    }
    eprintln!(
        "compared with Go: {counts:?}, {} differ; {unrepresentable} not UTF-8, skipped",
        fails.len()
    );
    assert!(
        fails.is_empty(),
        "{} differ:\n{}",
        fails.len(),
        fails[..fails.len().min(20)].join("\n")
    );
}

/// The known_hosts port against Go's knownhosts, over the files, hosts and keys
/// compare_knownhosts_record_test.go recorded into compare/knownhosts.jsonl.
#[test]
fn knownhosts_compare_with_go() {
    use crate::knownhosts::{Db, go_base64_decode, line, normalize, parse_public_key};
    #[derive(serde::Deserialize)]
    struct Kh {
        op: String,
        #[serde(default, rename = "in", deserialize_with = "nullable")]
        input: Vec<String>,
        #[serde(default)]
        out: String,
        #[serde(default)]
        keys: Vec<String>,
    }
    let file = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../compare/knownhosts.jsonl"
    ))
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut keys = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut fails = Vec::new();
    for l in file.lines() {
        let c: Kh = serde_json::from_str(l).unwrap();
        let got = match c.op.as_str() {
            "keys" => {
                for k in &c.keys {
                    match parse_public_key(&unhex(k)) {
                        Ok(key) => keys.push(Some(key)),
                        Err(e) => {
                            fails.push(format!("key {k}: Go reads it, Rust: {e}"));
                            keys.push(None);
                        }
                    }
                }
                continue;
            }
            "check" => {
                let content = unhex(&c.input[0]);
                let ki: usize = c.input[2].parse().unwrap();
                let mut db = Db::default();
                match db.read(&content, "<known_hosts>") {
                    Err(e) => format!("error: {e}"),
                    Ok(()) => match &keys[ki] {
                        None => "error: key not read".into(),
                        Some(key) => match db.check(&c.input[1], "192.168.50.44:22", key, now) {
                            Ok(()) => "ok".into(),
                            Err(e) => format!("error: {e}"),
                        },
                    },
                }
            }
            "normalize" => normalize(&c.input[0]),
            "line" => {
                let ki: usize = c.input[1].parse().unwrap();
                match &keys[ki] {
                    Some(key) => line(&[&c.input[0]], key),
                    None => "key not read".into(),
                }
            }
            "base64" => match go_base64_decode(&unhex(&c.input[0])) {
                Ok(b) => hx(&b),
                Err(e) => format!("error: {e}"),
            },
            op => panic!("unknown op {op}"),
        };
        *counts.entry(c.op.clone()).or_default() += 1;
        if got != c.out {
            // The file (check) and the text (base64) are hex; the rest is as written.
            let mut shown = c.input.clone();
            if matches!(c.op.as_str(), "check" | "base64") {
                shown[0] = String::from_utf8_lossy(&unhex(&shown[0])).into_owned();
            }
            fails.push(format!(
                "{} {:?}: Go {:?}, Rust {:?}",
                c.op, shown, c.out, got
            ));
        }
    }
    eprintln!(
        "known_hosts compared with Go: {counts:?}, {} differ",
        fails.len()
    );
    assert!(
        fails.is_empty(),
        "{} differ:\n{}",
        fails.len(),
        fails[..fails.len().min(25)].join("\n")
    );
}
