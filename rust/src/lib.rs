//! nas-admin in Rust: administers the NAS as its "automation" admin account, whose
//! password is in OpenBao (secret/nas/automation) and never typed or printed. Converted
//! from the Go package beside it (ATT-86, ATT-52), one function at a time, each compared
//! with the Go; the Go stays until its last user (the nas tool, router, homesvc, nascred)
//! has converted.
//!
//! `setup_machine` (SetupMachine) signs in to the NAS once by password over SSH, with
//! russh, to install this PC's key; it is in `setup.rs`, and the Go known_hosts handling it
//! needs in `knownhosts.rs`.

use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::process::{Command, Stdio};

mod knownhosts;
mod setup;

pub use setup::{setup_machine, setup_machine_at};
/// The crate's errors, worded as the Go's.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The NAS, by name, never the IP (the router's DHCP reservation).
pub const HOST: &str = "nas";

/// DSM's web API.
pub const DSM: &str = "https://nas.home.romaine.life:5001/webapi/entry.cgi";

/// Where OpenBao keeps the automation account's password.
const PASSWORD_PATH: &str = "secret/data/nas/automation";

/// How long `password` gives OpenBao's read (Go's passwordTimeout).
const PASSWORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The automation account's password, read from OpenBao with this PC's device key, as
/// `password_ctx` does, within 30 seconds (Password). No Azure sign-in: a home PC needs
/// none.
pub fn password() -> Result<String, Error> {
    password_ctx(&netclient::Cancel::with_timeout(PASSWORD_TIMEOUT))
}

/// The automation account's password from OpenBao (secret/nas/automation) with this PC's
/// device key, ended where it is when `cancel` ends (PasswordContext).
pub fn password_ctx(cancel: &netclient::Cancel) -> Result<String, Error> {
    password_with(|path, out| authclient::bao_request_ctx(cancel, "GET", path, b"", out))
}

/// Password with OpenBao's read given, for tests to answer for it (Go's baoRead).
pub fn password_with(
    read: impl FnOnce(&str, &mut Vec<u8>) -> Result<(), authclient::Error>,
) -> Result<String, Error> {
    let mut b = Vec::new();
    if let Err(e) = read(PASSWORD_PATH, &mut b) {
        return Err(format!("reading secret/nas/automation from OpenBao: {e}").into());
    }
    let out: Answer = gojson::unmarshal(&b)
        .map_err(|e| format!("OpenBao's answer for secret/nas/automation: {e}"))?;
    if out.data.data.password.is_empty() {
        return Err("OpenBao secret/nas/automation has no password".into());
    }
    Ok(out.data.data.password)
}

gojson::go_struct! {
    struct Answer as "struct { Data struct { Data struct { Password string } } }" {
        pub data: AnswerData = "Data" as "struct { Data struct { Password string } }",
    }
}

gojson::go_struct! {
    struct AnswerData as "struct { Data struct { Password string } }" {
        pub data: Secret = "Data" as "struct { Password string }",
    }
}

gojson::go_struct! {
    struct Secret as "struct { Password string }" {
        pub password: String = "Password" as "string",
    }
}

/// What OpenSSH and sudo print on every call: the post-quantum key exchange warning and
/// sudo's first-use lecture.
const SSH_NOISE: &[&str] = &[
    "post-quantum",
    "openssh.com/pq",
    "may need to be upgraded",
    "store now, decrypt later",
    "usual lecture",
    "boils down to",
    "Respect the privacy",
    "Think before you type",
    "great power",
];

/// Go's bufio.Scanner limit as Clean sets it: a longer line ends the reading.
const MAX_LINE: usize = 1 << 20;

/// Copies r to w without the SSH noise lines, each line ended with "\n" (Clean). Lines
/// are read as Go's bufio.Scanner reads them: a "\r" before the "\n" is dropped, and a
/// line of a mebibyte or more ends the reading there.
pub fn clean(mut r: impl BufRead, w: &mut dyn Write) {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = match (&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            return;
        }
        let ended = buf.last() == Some(&b'\n');
        if !ended && buf.len() >= MAX_LINE {
            return; // bufio.ErrTooLong: Go's Scan stops.
        }
        let mut line = &buf[..buf.len() - usize::from(ended)];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        let noisy = SSH_NOISE
            .iter()
            .any(|n| line.windows(n.len()).any(|x| x == n.as_bytes()));
        if !noisy {
            let _ = w.write_all(line);
            let _ = w.write_all(b"\n");
        }
    }
}

/// Runs `command` as root on the NAS over the nas-admin SSH alias, sudo fed the password
/// on stdin. Only the command's first word runs under sudo, as with sudo itself.
pub fn sudo(command: &str, out: &mut dyn Write) -> Result<(), Error> {
    let pw = password()?;
    sudo_as(&pw, "ssh", command, out)
}

/// Sudo with the password and the ssh program given.
pub fn sudo_as(pw: &str, ssh: &str, command: &str, out: &mut dyn Write) -> Result<(), Error> {
    let args = [
        "-o",
        "BatchMode=yes",
        "nas-admin",
        &format!("sudo -S -p '' {command}"),
    ];
    let (buf, result) = run(ssh, &args, Some(format!("{pw}\n").as_bytes()), true);
    clean(io::Cursor::new(buf), out);
    result
}

/// Runs a program as Go's exec.Cmd does: `stdin` its stdin, or the null device when there
/// is none; with `combined`, its stdout and stderr one pipe (Go's Stdout and Stderr set to
/// one writer), the bytes in the order written; without, stdout alone (Go's Output). The
/// error is worded as Go's.
pub(crate) fn run(
    program: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
    combined: bool,
) -> (Vec<u8>, Result<(), Error>) {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let reader = if combined {
        let pipe = io::pipe().and_then(|(r, w)| Ok((r, w.try_clone()?, w)));
        let (reader, w1, w2) = match pipe {
            Ok(p) => p,
            Err(e) => return (Vec::new(), Err(e.into())),
        };
        cmd.stdout(w1).stderr(w2);
        Some(reader)
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        None
    };
    let spawned = cmd.spawn();
    // The pipe's write ends close with the Command, so the reading below ends with the child.
    drop(cmd);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return (Vec::new(), Err(start_error(program, e))),
    };
    if let (Some(mut si), Some(data)) = (child.stdin.take(), stdin) {
        // A child that exits without reading its stdin is no error, as in Go.
        let _ = si.write_all(data);
    }
    let mut buf = Vec::new();
    match reader {
        Some(mut r) => {
            let _ = r.read_to_end(&mut buf);
        }
        None => {
            let mut err = child.stderr.take().expect("piped");
            let drain = std::thread::spawn(move || io::copy(&mut err, &mut io::sink()));
            let _ = child.stdout.take().expect("piped").read_to_end(&mut buf);
            let _ = drain.join();
        }
    }
    (buf, exit_result(child.wait()))
}

/// Runs a program with stdin, stdout and stderr the null device (Go's exec.Cmd with none
/// set), for its exit alone.
pub(crate) fn run_quiet(program: &str, args: &[&str]) -> (Vec<u8>, Result<(), Error>) {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(s) => (Vec::new(), exit_result(Ok(s))),
        Err(e) => (Vec::new(), Err(start_error(program, e))),
    }
}

/// Go's error for a program that could not start.
fn start_error(program: &str, e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::NotFound {
        let var = if cfg!(windows) { "%PATH%" } else { "$PATH" };
        return format!(
            "exec: {}: executable file not found in {var}",
            quote(program)
        )
        .into();
    }
    format!("exec: {}: {}", quote(program), netfs::os_text(&e)).into()
}

/// Go's error for a program's exit: none for 0, else "exit status N" (on Windows a code of
/// 65536 or more in hex, "exit status 0xc0000005", as Go's ProcessState prints it).
fn exit_result(status: io::Result<std::process::ExitStatus>) -> Result<(), Error> {
    let status = status?;
    match status.code() {
        Some(0) => Ok(()),
        Some(c) if cfg!(windows) && c as u32 >= 1 << 16 => {
            Err(format!("exit status {:#x}", c as u32).into())
        }
        Some(c) => Err(format!("exit status {c}").into()),
        None => Err("signal: killed".into()),
    }
}

/// A DSM web API session.
pub struct Session {
    sid: String,
    token: String,
    url: String,
}

impl Session {
    /// Signs in to DSM as the automation account (Login).
    pub fn login() -> Result<Session, Error> {
        let pw = password()?;
        Session::login_at(DSM, &pw)
    }

    /// Login at a DSM URL with the password given, for tests against a stand-in DSM.
    pub fn login_at(url: &str, pw: &str) -> Result<Session, Error> {
        let mut s = Session {
            sid: String::new(),
            token: String::new(),
            url: url.to_string(),
        };
        let v = [
            ("api", "SYNO.API.Auth"),
            ("version", "7"),
            ("method", "login"),
            ("account", "automation"),
            ("passwd", pw),
            ("format", "sid"),
            ("enable_syno_token", "yes"),
            ("session", "automation"),
        ];
        let b = s.post(&encode(v.iter().map(|&(k, v)| (k, v))))?;
        (s.sid, s.token) = login_answer(&b)?;
        Ok(s)
    }

    /// Runs one API method; params' values go as given (DSM wants them JSON-encoded:
    /// name='"tools"'). The answer is DSM's JSON as it came, its surrounding space
    /// trimmed (Go's json.RawMessage).
    pub fn call(
        &self,
        api: &str,
        version: &str,
        method: &str,
        params: &HashMap<String, String>,
    ) -> Result<Vec<u8>, Error> {
        let mut v: Vec<(&str, &str)> = vec![
            ("api", api),
            ("version", version),
            ("method", method),
            ("_sid", &self.sid),
        ];
        for (k, p) in params {
            match v.iter_mut().find(|(key, _)| key == k) {
                Some(e) => e.1 = p,
                None => v.push((k, p)),
            }
        }
        call_answer(&self.post(&encode(v.into_iter()))?)
    }

    /// Signs out; its errors are dropped, as the Go's are.
    pub fn logout(&self) {
        let mut p = HashMap::new();
        p.insert("session".to_string(), "automation".to_string());
        let _ = self.call("SYNO.API.Auth", "7", "logout", &p);
    }

    /// One POST of a form to DSM: its answer's body, or Go's error for a status not 200.
    fn post(&self, form: &str) -> Result<Vec<u8>, Error> {
        let mut req = netclient::Request::post(
            &self.url,
            "application/x-www-form-urlencoded",
            form.as_bytes().to_vec(),
        );
        if !self.token.is_empty() {
            req = req.header("X-SYNO-TOKEN", &self.token);
        }
        let mut resp = netclient::client().send(req)?;
        let mut b = Vec::new();
        resp.body().read_to_end(&mut b)?;
        if resp.status() != 200 {
            return Err(format!("DSM: HTTP {}", resp.status()).into());
        }
        Ok(b)
    }
}

gojson::go_struct! {
    struct Login as "struct { Success bool; Data struct { Sid string; Synotoken string }; Error struct { Code int } }" {
        pub success: bool = "Success" as "bool",
        pub data: LoginData = "Data" as "struct { Sid string; Synotoken string }",
        pub error: LoginError = "Error" as "struct { Code int }",
    }
}

gojson::go_struct! {
    struct LoginData as "struct { Sid string; Synotoken string }" {
        pub sid: String = "Sid" as "string",
        pub synotoken: String = "Synotoken" as "string",
    }
}

gojson::go_struct! {
    struct LoginError as "struct { Code int }" {
        pub code: i64 = "Code" as "int",
    }
}

/// Go's url.Values.Encode: keys sorted, each "key=value" query-escaped, joined by "&".
pub fn encode<'a>(v: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    let mut v: Vec<(&str, &str)> = v.collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.iter()
        .map(|(k, x)| format!("{}={}", query_escape(k), query_escape(x)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Go's url.QueryEscape: letters, digits and "-_.~" kept, a space as "+", every other
/// byte as %XX.
pub fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for &c in s.as_bytes() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(c as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{c:02X}")),
        }
    }
    out
}

/// Reads key=value arguments (ParseParams); a later key wins.
pub fn parse_params(args: &[String]) -> Result<HashMap<String, String>, Error> {
    let mut m = HashMap::new();
    for a in args {
        match a.split_once('=') {
            Some((k, v)) if !k.is_empty() => {
                m.insert(k.to_string(), v.to_string());
            }
            _ => return Err(format!("{} is not key=value", quote(a)).into()),
        }
    }
    Ok(m)
}

/// The user's home, for ~/.ssh (HomeDir); empty when there is none.
pub fn home_dir() -> std::path::PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(Into::into).unwrap_or_default()
}

/// An ssh config names a host: a "Host" line (any case) listing it (hasHost).
pub fn has_host(config: &str, name: &str) -> bool {
    config.split('\n').any(|line| {
        let f: Vec<&str> = line.split(go_space).filter(|w| !w.is_empty()).collect();
        f.len() >= 2 && fold_eq(f[0], "host") && f[1..].contains(&name)
    })
}

/// Go's strings.EqualFold against a lower-case ASCII word: ASCII in any case, and the
/// two characters Go folds into ASCII letters, ſ (s) and the Kelvin sign (k).
fn fold_eq(s: &str, lower: &str) -> bool {
    let fold = |c: char| match c {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        c => c.to_ascii_lowercase(),
    };
    s.chars().map(fold).eq(lower.chars())
}

/// Go's unicode.IsSpace, which strings.Fields splits on.
fn go_space(c: char) -> bool {
    c.is_whitespace()
}

/// Go's strconv.Quote: control characters and quotes escaped, printable text kept.
/// Unassigned code points, which Go also counts unprintable, are kept as written here.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c.is_control() || (c.is_whitespace() && c != ' ') || go_unprintable(c) => {
                if (c as u32) < 0x10000 {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                } else {
                    out.push_str(&format!("\\U{:08x}", c as u32))
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests;

/// DSM's answer to a login, as Login reads it: the session and its token, or the error.
fn login_answer(b: &[u8]) -> Result<(String, String), Error> {
    let login: Login = gojson::unmarshal(b)?;
    if !login.success {
        return Err(format!("DSM login failed: {}", login.error.code).into());
    }
    Ok((login.data.sid, login.data.synotoken))
}

/// DSM's answer to a call as Go's json.RawMessage takes it: checked as JSON, then the
/// value as written, without the space around it.
fn call_answer(b: &[u8]) -> Result<Vec<u8>, Error> {
    gojson::Json::parse(b)?;
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !ws(c)).map_or(start, |i| i + 1);
    Ok(b[start..end].to_vec())
}

#[cfg(test)]
mod compare;

/// Characters Go's unicode.IsPrint (Unicode 15.0) counts unprintable beyond the
/// controls and spaces: the format characters (Cf) and private use (Co).
fn go_unprintable(c: char) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0xAD, 0xAD),
        (0x600, 0x605),
        (0x61C, 0x61C),
        (0x6DD, 0x6DD),
        (0x70F, 0x70F),
        (0x890, 0x891),
        (0x8E2, 0x8E2),
        (0x180E, 0x180E),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2066, 0x206F),
        (0xFEFF, 0xFEFF),
        (0xFFF9, 0xFFFB),
        (0x110BD, 0x110BD),
        (0x110CD, 0x110CD),
        (0x13430, 0x1343F),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0001, 0xE0001),
        (0xE0020, 0xE007F),
        (0xE000, 0xF8FF),
        (0xF0000, 0xFFFFD),
        (0x100000, 0x10FFFD),
    ];
    let c = c as u32;
    RANGES.iter().any(|&(a, b)| (a..=b).contains(&c))
}
