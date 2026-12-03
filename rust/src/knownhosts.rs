//! Go's golang.org/x/crypto/ssh/knownhosts (v0.58.0) as SetupMachine uses it: reading a
//! known_hosts file, checking a host's key against it the way `knownhosts.New`'s callback
//! does (certificates through Go's `CertChecker`), and writing a line (`Normalize`,
//! `Line`). Errors are worded as Go's. Compared with Go over generated files in
//! `compare.rs`.

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use russh::keys::ssh_key::{Certificate, PublicKey, certificate::CertType};
use sha1::Sha1;

/// A key as Go's ssh.PublicKey holds it: its type, its wire form (Marshal) and, for a
/// certificate, the key it certifies (plainKeyBlob) and the certificate itself.
#[derive(Clone, Debug)]
pub struct Key {
    pub typ: String,
    pub blob: Vec<u8>,
    plain: Vec<u8>,
    cert: Option<Box<Certificate>>,
}

impl Key {
    /// A key the SSH library parsed, as Go holds it.
    pub fn from_public(k: &PublicKey) -> Key {
        let blob = k.to_bytes().unwrap_or_default();
        Key {
            typ: k.algorithm().as_str().to_string(),
            plain: blob.clone(),
            blob,
            cert: None,
        }
    }

    /// A host certificate the SSH library parsed, as Go holds it.
    pub fn from_cert(c: &Certificate) -> Key {
        let blob = c.to_bytes().unwrap_or_default();
        let plain = PublicKey::from(c.public_key().clone())
            .to_bytes()
            .unwrap_or_default();
        Key {
            typ: format!("{}-cert-v01@openssh.com", c.algorithm().as_str()),
            blob,
            plain,
            cert: Some(Box::new(c.clone())),
        }
    }
}

/// Go's ssh.ParsePublicKey, with Go's words for what it refuses.
pub fn parse_public_key(b: &[u8]) -> Result<Key, String> {
    let Some((algo, rest)) = parse_string(b) else {
        return Err("ssh: short read".into());
    };
    let algo = String::from_utf8_lossy(algo).into_owned();
    const PLAIN: &[&str] = &[
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
    ];
    const CERT: &[&str] = &[
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-dss-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
    ];
    const MLDSA: &[&str] = &[
        "ssh-mldsa-44",
        "ssh-mldsa-65",
        "ssh-mldsa-87",
        "ssh-mldsa-44-cert-v01@golang.org",
        "ssh-mldsa-65-cert-v01@golang.org",
        "ssh-mldsa-87-cert-v01@golang.org",
    ];
    if PLAIN.contains(&algo.as_str()) {
        let k = PublicKey::from_bytes(b).map_err(|e| key_error(&e, rest))?;
        let mut key = Key::from_public(&k);
        key.typ = algo;
        return Ok(key);
    }
    if CERT.contains(&algo.as_str()) {
        let c = Certificate::from_bytes(b).map_err(|e| key_error(&e, rest))?;
        let mut key = Key::from_cert(&c);
        key.typ = algo;
        return Ok(key);
    }
    if MLDSA.contains(&algo.as_str()) {
        return Err(format!(
            "ssh: {algo} keys are read by Go's ssh package but not by the Rust nas-admin"
        ));
    }
    let format = match algo.as_str() {
        "rsa-sha2-256" | "rsa-sha2-512" => "ssh-rsa",
        "rsa-sha2-256-cert-v01@openssh.com" | "rsa-sha2-512-cert-v01@openssh.com" => {
            "ssh-rsa-cert-v01@openssh.com"
        }
        _ => "",
    };
    if !format.is_empty() {
        return Err(format!(
            "ssh: signature algorithm {} isn't a key format; key is malformed and should be re-encoded with type {}",
            crate::quote(&algo),
            crate::quote(format)
        ));
    }
    Err(format!("ssh: unknown key algorithm: {algo}"))
}

/// The SSH library's refusal of a key's fields, in the words Go uses most: a key cut
/// short is a short read, one with bytes after it trailing junk.
fn key_error(e: &russh::keys::ssh_key::Error, _rest: &[u8]) -> String {
    use russh::keys::ssh_key::Error as E;
    use russh::keys::ssh_key::encoding::Error as Enc;
    match e {
        E::Encoding(Enc::Length) => "ssh: short read".into(),
        E::TrailingData { .. } | E::Encoding(Enc::TrailingData { .. }) => {
            "ssh: trailing junk in public key".into()
        }
        other => format!("ssh: {other}"),
    }
}

/// An SSH string: a 32-bit big-endian length, then that many bytes.
fn parse_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let rest = &b[4..];
    if rest.len() < n {
        return None;
    }
    Some((&rest[..n], &rest[n..]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Addr {
    host: String,
    port: String,
}

impl Addr {
    /// Go's addr.String.
    fn string(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

enum Matcher {
    Patterns(Vec<(bool, Addr)>),
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

impl Matcher {
    fn matches(&self, a: &Addr) -> bool {
        match self {
            Matcher::Patterns(ps) => {
                let mut matched = false;
                for (negate, p) in ps {
                    if !(wildcard_match(p.host.as_bytes(), a.host.as_bytes()) && p.port == a.port) {
                        continue;
                    }
                    if *negate {
                        return false;
                    }
                    matched = true;
                }
                matched
            }
            Matcher::Hashed { salt, hash } => hash_host(&normalize(&a.string()), salt) == *hash,
        }
    }
}

/// Go's wildcardMatch: `*` any run, `?` any one byte.
fn wildcard_match(mut pat: &[u8], mut s: &[u8]) -> bool {
    loop {
        if pat.is_empty() {
            return s.is_empty();
        }
        if s.is_empty() {
            return false;
        }
        if pat[0] == b'*' {
            if pat.len() == 1 {
                return true;
            }
            return (0..s.len()).any(|j| wildcard_match(&pat[1..], &s[j..]));
        }
        if pat[0] == b'?' || pat[0] == s[0] {
            pat = &pat[1..];
            s = &s[1..];
        } else {
            return false;
        }
    }
}

fn hash_host(hostname: &str, salt: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(salt).expect("HMAC takes any key");
    mac.update(hostname.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

struct DbLine {
    cert: bool,
    matcher: Matcher,
    key: Key,
}

/// Go's hostKeyDB: the lines read, and the revoked keys by their plain blob.
#[derive(Default)]
pub struct Db {
    revoked: HashMap<Vec<u8>, ()>,
    lines: Vec<DbLine>,
}

/// Why a host key was refused, as Go's callback answers.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Go's *KeyError with no keys wanted: nothing in the file names the host.
    Unknown,
    /// Go's *KeyError with keys wanted: the file names the host with other keys.
    Mismatch,
    /// Go's *RevokedError.
    Revoked,
    /// Any other error, in Go's words.
    Other(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Unknown => f.write_str("knownhosts: key is unknown"),
            Refused::Mismatch => f.write_str("knownhosts: key mismatch"),
            Refused::Revoked => f.write_str("knownhosts: key is revoked"),
            Refused::Other(s) => f.write_str(s),
        }
    }
}

/// bufio.MaxScanTokenSize: a known_hosts line as long ends Go's reading.
const MAX_TOKEN: usize = 64 * 1024;

impl Db {
    /// Go's hostKeyDB.Read of one file's bytes, named `filename` in its errors.
    pub fn read(&mut self, content: &[u8], filename: &str) -> Result<(), String> {
        let mut rest = content;
        let mut num = 0;
        while !rest.is_empty() {
            let (raw, ended, next) = match rest.iter().position(|&c| c == b'\n') {
                Some(i) => (&rest[..i], true, &rest[i + 1..]),
                None => (rest, false, &rest[rest.len()..]),
            };
            if raw.len() + usize::from(ended) > MAX_TOKEN || (!ended && raw.len() >= MAX_TOKEN) {
                return Err("bufio.Scanner: token too long".into());
            }
            rest = next;
            num += 1;
            let mut line = raw;
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            let line = trim_space(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            if let Err(e) = self.parse_line(line) {
                return Err(format!("knownhosts: {filename}:{num}: {e}"));
            }
        }
        Ok(())
    }

    fn parse_line(&mut self, line: &[u8]) -> Result<(), String> {
        let (marker, pattern, key) = parse_line(line)?;
        if marker == "@revoked" {
            self.revoked.insert(key.plain.clone(), ());
            return Ok(());
        }
        let matcher = if pattern.as_bytes()[0] == b'|' {
            new_hashed_host(&pattern)?
        } else {
            new_hostname_matcher(&pattern)?
        };
        self.lines.push(DbLine {
            cert: marker == "@cert-authority",
            matcher,
            key,
        });
        Ok(())
    }

    /// Go's CertChecker.CheckHostKey over this database (knownhosts.New's callback):
    /// `address` is the host as dialed ("nas:22"), `remote` the address connected to,
    /// `now` the Unix time a certificate is checked at.
    pub fn check(&self, address: &str, remote: &str, key: &Key, now: i64) -> Result<(), Refused> {
        let Some(cert) = &key.cert else {
            return self.check_plain(address, remote, key);
        };
        if cert.cert_type() != CertType::Host {
            return Err(Refused::Other(format!(
                "ssh: certificate presented as a host key has type {}",
                u32::from(cert.cert_type())
            )));
        }
        let authority = PublicKey::from(cert.signature_key().clone())
            .to_bytes()
            .unwrap_or_default();
        if !self.is_host_authority(&authority, address) {
            return Err(Refused::Other(format!(
                "ssh: no authorities for hostname: {address}"
            )));
        }
        let hostname = split_host_port(address).map_err(Refused::Other)?.0;
        self.check_cert(&hostname, key, cert, &authority, now)
    }

    fn is_host_authority(&self, authority: &[u8], address: &str) -> bool {
        let Ok((host, port)) = split_host_port(address) else {
            return false;
        };
        let a = Addr { host, port };
        self.lines
            .iter()
            .any(|l| l.cert && l.key.blob == authority && l.matcher.matches(&a))
    }

    /// Go's CertChecker.CheckCert for a host certificate, with no critical options
    /// supported, as knownhosts.New leaves it.
    fn check_cert(
        &self,
        principal: &str,
        key: &Key,
        cert: &Certificate,
        authority: &[u8],
        now: i64,
    ) -> Result<(), Refused> {
        if self.revoked.contains_key(&key.plain) || self.revoked.contains_key(authority) {
            return Err(Refused::Other(format!(
                "ssh: certificate serial {} revoked",
                cert.serial()
            )));
        }
        if let Some((opt, _)) = cert
            .critical_options()
            .iter()
            .find(|(opt, _)| opt.as_str() != "source-address")
        {
            return Err(Refused::Other(format!(
                "ssh: unsupported critical option {} in certificate",
                crate::quote(opt)
            )));
        }
        let principals = cert.valid_principals();
        if !principals.is_empty() && !principals.iter().any(|p| p == principal) {
            let list: Vec<String> = principals.iter().map(|p| crate::quote(p)).collect();
            return Err(Refused::Other(format!(
                "ssh: principal {} not in the set of valid principals for given certificate: [{}]",
                crate::quote(principal),
                list.join(" ")
            )));
        }
        let after = cert.valid_after() as i64;
        if after < 0 || now < after {
            return Err(Refused::Other("ssh: cert is not yet valid".into()));
        }
        let before = cert.valid_before() as i64;
        if cert.valid_before() != u64::MAX && (now >= before || before < 0) {
            return Err(Refused::Other("ssh: cert has expired".into()));
        }
        if cert.verify_signature().is_err() {
            return Err(Refused::Other(
                "ssh: certificate signature does not verify".into(),
            ));
        }
        Ok(())
    }

    /// Go's hostKeyDB.check, the callback for a plain key.
    fn check_plain(&self, address: &str, remote: &str, key: &Key) -> Result<(), Refused> {
        if self.revoked.contains_key(&key.plain) {
            return Err(Refused::Revoked);
        }
        let mut a = match split_host_port(remote) {
            Ok((host, port)) => Addr { host, port },
            Err(e) => {
                return Err(Refused::Other(format!(
                    "knownhosts: SplitHostPort({remote}): {e}"
                )));
            }
        };
        if !address.is_empty() {
            a = match split_host_port(address) {
                Ok((host, port)) => Addr { host, port },
                Err(e) => {
                    return Err(Refused::Other(format!(
                        "knownhosts: SplitHostPort({address}): {e}"
                    )));
                }
            };
        }
        let mut wanted = false;
        for l in &self.lines {
            if !l.matcher.matches(&a) {
                continue;
            }
            wanted = true;
            if l.key.blob == key.blob {
                return Ok(());
            }
        }
        Err(if wanted {
            Refused::Mismatch
        } else {
            Refused::Unknown
        })
    }
}

fn trim_space(mut b: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = b {
        b = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = b {
        b = rest;
    }
    b
}

/// Go's nextWord: up to the first space or tab, and the rest trimmed.
fn next_word(line: &[u8]) -> (String, &[u8]) {
    match line.iter().position(|&c| c == b' ' || c == b'\t') {
        None => (String::from_utf8_lossy(line).into_owned(), &[]),
        Some(i) => (
            String::from_utf8_lossy(&line[..i]).into_owned(),
            trim_space(&line[i..]),
        ),
    }
}

fn parse_line(line: &[u8]) -> Result<(String, String, Key), String> {
    let mut marker = String::new();
    let mut line = line;
    let (w, next) = next_word(line);
    if w == "@cert-authority" || w == "@revoked" {
        marker = w;
        line = next;
    }
    let (host, line) = next_word(line);
    if host.starts_with('@') {
        return Err(format!(
            "knownhosts: unexpected marker: {}",
            crate::quote(&host)
        ));
    }
    if line.is_empty() {
        return Err("knownhosts: missing host pattern".into());
    }
    let (want_type, line) = next_word(line);
    if line.is_empty() {
        return Err("knownhosts: missing key type pattern".into());
    }
    let (blob, _) = next_word(line);
    let bytes = go_base64_decode(blob.as_bytes())?;
    let key = parse_public_key(&bytes)?;
    if key.typ != want_type {
        return Err(format!(
            "knownhosts: key type mismatch: found {}, want {}",
            crate::quote(&key.typ),
            crate::quote(&want_type)
        ));
    }
    Ok((marker, host, key))
}

fn new_hostname_matcher(pattern: &str) -> Result<Matcher, String> {
    let mut ps = Vec::new();
    for p in pattern.split(',') {
        if p.is_empty() {
            continue;
        }
        let (negate, p) = match p.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, p),
        };
        if p.is_empty() {
            return Err("knownhosts: negation without following hostname".into());
        }
        let a = if p.starts_with('[') {
            let (host, port) = split_host_port(p)?;
            Addr { host, port }
        } else {
            match split_host_port(p) {
                Ok((host, port)) => Addr { host, port },
                Err(_) => Addr {
                    host: p.to_string(),
                    port: "22".into(),
                },
            }
        };
        ps.push((negate, a));
    }
    Ok(Matcher::Patterns(ps))
}

fn new_hashed_host(encoded: &str) -> Result<Matcher, String> {
    let parts: Vec<&str> = encoded.split('|').collect();
    if parts.len() != 4 {
        return Err(format!(
            "knownhosts: got {} components, want 3",
            parts.len()
        ));
    }
    let salt = go_base64_decode(parts[2].as_bytes())?;
    let hash = go_base64_decode(parts[3].as_bytes())?;
    if parts[1] != "1" {
        return Err(format!(
            "knownhosts: got hash type {}, must be '1'",
            parts[1]
        ));
    }
    Ok(Matcher::Hashed { salt, hash })
}

/// Go's net.SplitHostPort, with its errors' words.
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    let err = |why: &str| Err(format!("address {hostport}: {why}"));
    let b = hostport.as_bytes();
    let Some(i) = hostport.rfind(':') else {
        return err("missing port in address");
    };
    let (host, j, k);
    if b[0] == b'[' {
        let Some(end) = hostport.find(']') else {
            return err("missing ']' in address");
        };
        if end + 1 == b.len() {
            return err("missing port in address");
        } else if end + 1 != i {
            if b[end + 1] == b':' {
                return err("too many colons in address");
            }
            return err("missing port in address");
        }
        host = &hostport[1..end];
        (j, k) = (1, end + 1);
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return err("too many colons in address");
        }
        (j, k) = (0, 0);
    }
    if hostport[j..].contains('[') {
        return err("unexpected '[' in address");
    }
    if hostport[k..].contains(']') {
        return err("unexpected ']' in address");
    }
    Ok((host.to_string(), hostport[i + 1..].to_string()))
}

/// Go's knownhosts.Normalize: the host alone on port 22, else "[host]:port".
pub fn normalize(address: &str) -> String {
    let (mut host, port) = match split_host_port(address) {
        Ok(hp) => hp,
        Err(_) => (address.to_string(), "22".to_string()),
    };
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = host[1..host.len() - 1].to_string();
    }
    if port == "22" {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// Go's knownhosts.Line: the addresses normalized, then the key.
pub fn line(addresses: &[&str], key: &Key) -> String {
    let hosts: Vec<String> = addresses.iter().map(|a| normalize(a)).collect();
    format!(
        "{} {} {}",
        hosts.join(","),
        key.typ,
        base64_encode(&key.blob)
    )
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Go's base64.StdEncoding.EncodeToString.
fn base64_encode(b: &[u8]) -> String {
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(v >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Go's base64.StdEncoding.DecodeString: padding required, "\r" and "\n" skipped, and
/// Go's error ("illegal base64 data at input byte N") at the byte Go names.
pub fn go_base64_decode(src: &[u8]) -> Result<Vec<u8>, String> {
    let corrupt = |at: usize| Err(format!("illegal base64 data at input byte {at}"));
    let decode = |c: u8| ALPHABET.iter().position(|&a| a == c).map(|p| p as u32);
    let mut out = Vec::new();
    let mut si = 0;
    while si < src.len() {
        let mut dbuf = [0u32; 4];
        let mut dlen = 4;
        let mut j = 0;
        let mut trailing = None;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out);
                }
                return corrupt(si - j);
            }
            let c = src[si];
            si += 1;
            if let Some(v) = decode(c) {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            if c != b'=' {
                return corrupt(si - 1);
            }
            match j {
                0 | 1 => return corrupt(si - 1),
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() {
                        return corrupt(src.len());
                    }
                    if src[si] != b'=' {
                        return corrupt(si - 1);
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                trailing = Some(si);
            }
            dlen = j;
            break;
        }
        let v = dbuf[0] << 18 | dbuf[1] << 12 | dbuf[2] << 6 | dbuf[3];
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        out.extend_from_slice(&bytes[..dlen - 1]);
        if let Some(at) = trailing {
            return corrupt(at);
        }
        if dlen < 4 {
            return Ok(out);
        }
    }
    Ok(out)
}
