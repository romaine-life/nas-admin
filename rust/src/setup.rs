//! SetupMachine (setup.go): gives this PC the automation account's SSH key and the
//! nas-admin host alias, and trusts the NAS's git repos, signing in to the NAS once by
//! password over SSH to install the key.
//!
//! The password: `password()` reads it from OpenBao into a `String` on this thread's
//! stack frame; it is moved into the SSH sign-in (russh's password request, encrypted on
//! the wire) and dropped when the sign-in ends, before the key is sent. It is never
//! written to a file, a log, an argument or the environment.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::sync::Arc;

use netfs::filepath;
use russh::client::{self, AuthResult};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
use russh::{ChannelMsg, Sig};

use crate::knownhosts::{self, Db, Key, Refused};
use crate::{Error, HOST, clean, has_host, home_dir, password, run};

const SSH_CONFIG_ENTRY: &str = "
Host nas-admin
  HostName nas
  User automation
  IdentityFile ~/.ssh/nas_automation
  IdentitiesOnly yes
";

/// What git is told to trust: the NAS's shares, for any user.
const TRUST: &str = "%(prefix)///NelsonNAS/files/*";

/// The key goes to the NAS on stdin, so nothing in it is parsed by the NAS's shell.
const SCRIPT: &str = r#"mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && read -r key && { grep -qxF "$key" "$HOME/.ssh/authorized_keys" 2>/dev/null || echo "$key" >> "$HOME/.ssh/authorized_keys"; } && chmod 600 "$HOME/.ssh/authorized_keys""#;

/// Gives this PC the automation account's SSH key and the nas-admin host alias, and
/// trusts the NAS's git repos (SetupMachine). It signs in once with the password from
/// OpenBao, so nothing is typed. Each step is skipped when already done.
pub fn setup_machine(log: &mut dyn Write) -> Result<(), Error> {
    setup_machine_at(log, &format!("{HOST}:22"), password)
}

/// SetupMachine signing in to the SSH server at `addr` with the password `password`
/// gives: the real NAS is `nas:22` and OpenBao's password; a test's is a stand-in.
pub fn setup_machine_at(
    log: &mut dyn Write,
    addr: &str,
    password: impl FnOnce() -> Result<String, Error>,
) -> Result<(), Error> {
    let home = home_dir().to_string_lossy().into_owned();
    let ssh_dir = filepath::join(&[&home, ".ssh"]);
    let key = filepath::join(&[&ssh_dir, "nas_automation"]);
    if let Err(e) = std::fs::metadata(&key)
        && e.kind() == io::ErrorKind::NotFound
    {
        let comment = format!("automation@NelsonNAS ({})", hostname());
        let args = ["-q", "-t", "ed25519", "-N", "", "-C", &comment, "-f", &key];
        let (out, result) = run("ssh-keygen", &args, None, true);
        let _ = log.write_all(&out);
        if let Err(e) = result {
            return Err(format!("ssh-keygen: {e}").into());
        }
        let _ = writeln!(log, "made {key}");
    }
    let pub_path = format!("{key}.pub");
    let public = std::fs::read(&pub_path).map_err(|e| netfs::path_error("open", &pub_path, e))?;
    authorize(
        go_trim_space(&public),
        &filepath::join(&[&ssh_dir, "known_hosts"]),
        addr,
        password,
    )?;

    let cfg = filepath::join(&[&ssh_dir, "config"]);
    let b = std::fs::read(&cfg).unwrap_or_default();
    if !has_host(&String::from_utf8_lossy(&b), "nas-admin") {
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&cfg)
            .map_err(|e| netfs::path_error("open", &cfg, e))?;
        f.write_all(SSH_CONFIG_ENTRY.as_bytes())
            .map_err(|e| netfs::path_error("write", &cfg, e))?;
        drop(f);
        let _ = writeln!(log, "added Host nas-admin to {cfg}");
    }

    let (have, _) = run(
        "git",
        &["config", "--global", "--get-all", "safe.directory"],
        None,
        false,
    );
    if !String::from_utf8_lossy(&have).contains("//NelsonNAS/files/*") {
        let add = ["config", "--global", "--add", "safe.directory", TRUST];
        if let (_, Err(e)) = crate::run_quiet("git", &add) {
            return Err(format!("git safe.directory: {e}").into());
        }
        let _ = writeln!(log, "git trusts {TRUST}");
    }

    let check = [
        "-o",
        "BatchMode=yes",
        "nas-admin",
        "echo nas-admin ok: $(whoami)",
    ];
    let (out, result) = run("ssh", &check, None, true);
    clean(io::Cursor::new(out), log);
    result
}

/// Go's os.Hostname: the machine's DNS host name, or empty when it can't be read.
fn hostname() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{
            ComputerNamePhysicalDnsHostname, GetComputerNameExW,
        };
        let mut n: u32 = 0;
        // SAFETY: a null buffer with size 0 asks only for the size needed.
        unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsHostname,
                std::ptr::null_mut(),
                &mut n,
            )
        };
        let mut buf = vec![0u16; n as usize + 1];
        let mut size = buf.len() as u32;
        // SAFETY: buf holds `size` UTF-16 units.
        let ok = unsafe {
            GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut size)
        };
        if ok == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..size as usize])
    }
    #[cfg(unix)]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            return s.trim_end_matches('\n').to_string();
        }
        let mut buf = [0u8; 256];
        // SAFETY: buf is writable for its length.
        if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
            return String::new();
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }
}

/// Go's strings.TrimSpace over bytes: Unicode white space off both ends.
fn go_trim_space(mut b: &[u8]) -> &[u8] {
    // char::is_whitespace is Unicode's White_Space, the set Go's unicode.IsSpace holds.
    while let Some(c) = first_char(b).filter(|c| c.is_whitespace()) {
        b = &b[c.len_utf8()..];
    }
    while let Some(c) = last_char(b).filter(|c| c.is_whitespace()) {
        b = &b[..b.len() - c.len_utf8()];
    }
    b
}

fn first_char(b: &[u8]) -> Option<char> {
    let n = b.len().min(4);
    (1..=n).find_map(|i| std::str::from_utf8(&b[..i]).ok()?.chars().next())
}

fn last_char(b: &[u8]) -> Option<char> {
    let n = b.len().min(4);
    (1..=n).find_map(|i| std::str::from_utf8(&b[b.len() - i..]).ok()?.chars().next())
}

/// Go's host key algorithms in Go's order (ssh.defaultHostKeyAlgos), the certificate
/// forms first, so a server with several keys shows the Rust the key it shows Go, and the
/// same key lands in known_hosts. Go's DSA and ML-DSA entries are left out: the SSH
/// library has neither.
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa { hash: None },
    Algorithm::Ed25519,
];

const HOST_CERTS: &[Algorithm] = &[
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa { hash: None },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Ed25519,
];

/// Appends `public` to automation's authorized_keys unless it's there, signing in by
/// password. An unknown host key is added to known_hosts (accept-new); a changed one is
/// refused.
fn authorize(
    public: &[u8],
    known_hosts: &str,
    addr: &str,
    password: impl FnOnce() -> Result<String, Error>,
) -> Result<(), Error> {
    let pw = password()?;
    let _ = OpenOptions::new()
        .append(true)
        .create(true)
        .open(known_hosts);
    let content =
        std::fs::read(known_hosts).map_err(|e| netfs::path_error("open", known_hosts, e))?;
    let mut db = Db::default();
    db.read(&content, known_hosts)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(sign_in_and_add(public, db, known_hosts, addr, pw))
}

/// The SSH library's handler: checks the host's key as Go's callback does.
struct Checker {
    db: Db,
    address: String,
    remote: String,
    known_hosts: String,
}

#[derive(Debug)]
enum Fail {
    Ssh(russh::Error),
    /// Go's error, already in Go's words.
    Go(String),
}

impl From<russh::Error> for Fail {
    fn from(e: russh::Error) -> Fail {
        Fail::Ssh(e)
    }
}

impl client::Handler for Checker {
    type Error = Fail;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Fail> {
        let key = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => Key::from_public(key),
            russh::keys::PublicKeyOrCertificate::Certificate(c) => Key::from_cert(c),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        match self.db.check(&self.address, &self.remote, &key, now) {
            Ok(()) => Ok(true),
            Err(Refused::Unknown) => {
                let line = knownhosts::line(&[&knownhosts::normalize(&self.address)], &key);
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&self.known_hosts)
                    .map_err(|e| {
                        Fail::Go(netfs::path_error("open", &self.known_hosts, e).to_string())
                    })?;
                writeln!(f, "{line}").map_err(|e| {
                    Fail::Go(netfs::path_error("write", &self.known_hosts, e).to_string())
                })?;
                Ok(true)
            }
            Err(refused) => Err(Fail::Go(refused.to_string())),
        }
    }
}

/// The connection's two ends, for Go's words for a failed read on it.
#[derive(Clone, Default)]
struct Ends {
    local: String,
    remote: String,
}

impl Ends {
    /// A russh error in Go's ssh package's words where they share a cause: the
    /// connection closed is EOF, and one broken is the read that failed, as Go's
    /// net.OpError words it ("read tcp <local>-><remote>: wsarecv: <system's words>").
    fn text(&self, e: &russh::Error) -> String {
        match e {
            russh::Error::IO(io) if io.kind() == io::ErrorKind::UnexpectedEof => "EOF".into(),
            russh::Error::IO(io) => {
                let op = if cfg!(windows) { "wsarecv" } else { "read" };
                format!(
                    "read tcp {}->{}: {op}: {}",
                    self.local,
                    self.remote,
                    netfs::os_text(io)
                )
            }
            russh::Error::Disconnect | russh::Error::HUP => "EOF".into(),
            other => other.to_string(),
        }
    }

    fn fail(&self, f: Fail) -> String {
        match f {
            Fail::Ssh(e) => self.text(&e),
            Fail::Go(s) => s,
        }
    }
}

async fn sign_in_and_add(
    public: &[u8],
    db: Db,
    known_hosts: &str,
    addr: &str,
    pw: String,
) -> Result<(), Error> {
    let by_password =
        |e: String| -> Error { format!("ssh automation@{HOST} by password: {e}").into() };
    let stream = dial(addr).await.map_err(by_password)?;
    let remote = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let ends = Ends {
        local: stream
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default(),
        remote: remote.clone(),
    };
    let mut config = client::Config::default();
    config.preferred.key = HOST_KEYS.into();
    config.preferred.host_key_certificates = HOST_CERTS.into();
    // Go's client sets no idle limit on the connection.
    config.inactivity_timeout = None;
    let checker = Checker {
        db,
        address: addr.to_string(),
        remote,
        known_hosts: known_hosts.to_string(),
    };
    let handshake = |e: String| by_password(format!("ssh: handshake failed: {e}"));
    let mut session = client::connect_stream(Arc::new(config), stream, checker)
        .await
        .map_err(|f| handshake(ends.fail(f)))?;
    authenticate(&mut session, pw, &ends)
        .await
        .map_err(handshake)?;

    let result = add_key(&session, public, &ends).await;
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    result
}

/// Go's client authentication with the methods SetupMachine gives it: "none" first, then
/// the password while the server offers it.
async fn authenticate(
    session: &mut client::Handle<Checker>,
    pw: String,
    ends: &Ends,
) -> Result<(), String> {
    const USER: &str = "automation";
    const MAX_TRIED: usize = 64; // Go's maxAuthClientTried
    let mut tried: Vec<&str> = Vec::new();
    let mut partial: Vec<&str> = Vec::new();
    let mut last_methods: Option<Vec<String>> = None;
    let mut method = Some("none");
    while let Some(m) = method {
        let answer = if m == "none" {
            session.authenticate_none(USER).await
        } else {
            session.authenticate_password(USER, pw.as_str()).await
        };
        let mut methods = None;
        let mut err = None;
        match answer {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(AuthResult::Failure {
                remaining_methods,
                partial_success,
            }) => {
                if partial_success {
                    partial.push(m);
                } else {
                    tried.push(m);
                }
                methods = Some(
                    remaining_methods
                        .iter()
                        .map(|k| String::from(<&str>::from(k)))
                        .collect::<Vec<_>>(),
                );
            }
            Err(russh::Error::Disconnect) => return Err("EOF".into()),
            Err(e) => {
                tried.push(m);
                err = Some(ends.text(&e));
            }
        }
        if partial.len() + tried.len() > MAX_TRIED {
            return Err(format!(
                "ssh: too many authentication attempts ({}), aborting",
                partial.len() + tried.len()
            ));
        }
        let methods = methods.or_else(|| last_methods.clone()).unwrap_or_default();
        last_methods = Some(methods.clone());
        method = if !tried.contains(&"password") && methods.iter().any(|x| x == "password") {
            Some("password")
        } else {
            None
        };
        if method.is_none()
            && let Some(e) = err
        {
            return Err(e);
        }
    }
    Err(format!(
        "ssh: unable to authenticate, attempted methods [{}], no supported methods remain",
        tried.join(" ")
    ))
}

/// Go's net.Dial("tcp", addr): each address the name has, in turn, the first failure in
/// Go's words.
async fn dial(addr: &str) -> Result<tokio::net::TcpStream, String> {
    let host = knownhosts::split_host_port(addr)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| addr.to_string());
    let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host(addr).await {
        Ok(a) => a.collect(),
        Err(e) => return Err(lookup_text(&host, &e)),
    };
    if addrs.is_empty() {
        return Err(format!("dial tcp: lookup {host}: no such host"));
    }
    let mut first = None;
    for a in &addrs {
        match tokio::net::TcpStream::connect(a).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                first.get_or_insert_with(|| {
                    let op = if cfg!(windows) {
                        "connectex"
                    } else {
                        "connect"
                    };
                    format!("dial tcp {a}: {op}: {}", netfs::os_text(&e))
                });
            }
        }
    }
    Err(first.unwrap_or_default())
}

/// Go's words for a name that didn't resolve.
fn lookup_text(host: &str, e: &io::Error) -> String {
    // WSAHOST_NOT_FOUND and WSANO_DATA are Go's "no such host" on Windows.
    let not_found = matches!(e.raw_os_error(), Some(11001 | 11004));
    if not_found || e.to_string().contains("failed to lookup address") {
        return format!("dial tcp: lookup {host}: no such host");
    }
    format!("dial tcp: lookup {host}: {}", netfs::os_text(e))
}

/// Opens a session, runs the script with the key on its stdin, and reads its combined
/// output and exit as Go's Session.CombinedOutput does.
async fn add_key(
    session: &client::Handle<Checker>,
    public: &[u8],
    ends: &Ends,
) -> Result<(), Error> {
    let fail = |e: String, out: &[u8]| -> Error {
        format!(
            "adding the key on the NAS: {e}: {}",
            String::from_utf8_lossy(out)
        )
        .into()
    };
    let mut channel = match session.channel_open_session().await {
        Ok(c) => c,
        Err(russh::Error::ChannelOpenFailure(why)) => {
            return Err(format!("ssh: rejected: {}", open_failure(&why)).into());
        }
        Err(e) => return Err(ends.text(&e).into()),
    };
    let mut out = Vec::new();
    channel
        .exec(true, SCRIPT)
        .await
        .map_err(|e| fail(ends.text(&e), &out))?;
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure) => {
                return Err(fail(format!("ssh: command {SCRIPT} failed"), &out));
            }
            Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, .. }) => out.extend_from_slice(&data),
            Some(_) => {}
            None => return Err(fail("EOF".into(), &out)),
        }
    }
    let mut stdin = public.to_vec();
    stdin.push(b'\n');
    let _ = channel.data(&stdin[..]).await;
    let _ = channel.eof().await;
    let mut status: i64 = -1;
    let (mut signal, mut msg) = (String::new(), String::new());
    while let Some(m) = channel.wait().await {
        match m {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, .. } => out.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => status = i64::from(exit_status),
            ChannelMsg::ExitSignal {
                signal_name,
                error_message,
                ..
            } => {
                signal = sig_name(&signal_name);
                msg = error_message;
            }
            _ => {}
        }
    }
    if status == 0 {
        return Ok(());
    }
    if status == -1 {
        if signal.is_empty() {
            return Err(fail(
                "wait: remote command exited without exit status or exit signal".into(),
                &out,
            ));
        }
        status = 128 + go_signal_number(&signal);
    }
    let mut text = format!("Process exited with status {status}");
    if !signal.is_empty() {
        text += &format!(" from signal {signal}");
    }
    if !msg.is_empty() {
        text += &format!(". Reason was: {msg}");
    }
    Err(fail(text, &out))
}

fn open_failure(why: &russh::ChannelOpenFailure) -> String {
    match why {
        russh::ChannelOpenFailure::AdministrativelyProhibited => {
            "administratively prohibited".into()
        }
        russh::ChannelOpenFailure::ConnectFailed => "connect failed".into(),
        russh::ChannelOpenFailure::UnknownChannelType => "unknown channel type".into(),
        russh::ChannelOpenFailure::ResourceShortage => "resource shortage".into(),
        russh::ChannelOpenFailure::Other { code, reason } => {
            format!("unknown reason {code} ({reason})")
        }
    }
}

fn sig_name(s: &Sig) -> String {
    match s {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(c) => c.as_str(),
    }
    .to_string()
}

/// Go's ssh signals table: the numbers Go adds to 128 for a signal it knows.
fn go_signal_number(name: &str) -> i64 {
    match name {
        "ABRT" => 6,
        "ALRM" => 14,
        "FPE" => 8,
        "HUP" => 1,
        "ILL" => 4,
        "INT" => 2,
        "KILL" => 9,
        "PIPE" => 13,
        "QUIT" => 3,
        "SEGV" => 11,
        "TERM" => 15,
        "USR1" => 10,
        "USR2" => 12,
        _ => 0,
    }
}
