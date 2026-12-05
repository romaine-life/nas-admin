//! nas_test.go, carried over.

use super::*;

#[test]
fn clean_drops_the_noise() {
    let input = "** WARNING: connection is not using a post-quantum key exchange algorithm.\n\
                 ** This session may be vulnerable to \"store now, decrypt later\" attacks.\n\
                 real output\n\
                 We trust you have received the usual lecture from the local System\n\
                 last line\n";
    let mut out = Vec::new();
    clean(io::Cursor::new(input), &mut out);
    assert_eq!(String::from_utf8(out).unwrap(), "real output\nlast line\n");
}

#[test]
fn parse_params_reads_key_values() {
    let m = parse_params(&[
        r#"name="tools""#.into(),
        r#"additional=["real_path"]"#.into(),
    ])
    .unwrap();
    assert_eq!(m["name"], r#""tools""#);
    assert_eq!(m["additional"], r#"["real_path"]"#);
    assert!(parse_params(&["novalue".into()]).is_err(), "accepted");
}

#[test]
fn has_host_finds_a_host_line() {
    let cfg = "Host nas\n  HostName nas\n\nHost nas-admin other\n  User automation\n";
    assert!(has_host(cfg, "nas-admin"));
    assert!(!has_host(cfg, "nas-ad"));
    assert!(has_host(cfg, "other"));
}

#[test]
fn password_reads_openbao() {
    let mut asked = String::new();
    let pw = password_with(|path, out| {
        asked = path.to_string();
        out.extend_from_slice(br#"{"data":{"data":{"password":"fixture-pw"}}}"#);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        (pw.as_str(), asked.as_str()),
        ("fixture-pw", "secret/data/nas/automation")
    );
    let err = password_with(|_, _| Err("device_not_registered".into())).unwrap_err();
    assert!(err.to_string().contains("device_not_registered"), "{err}");
    let empty = password_with(|_, out| {
        out.extend_from_slice(br#"{"data":{"data":{}}}"#);
        Ok(())
    });
    assert!(empty.is_err(), "an empty password passed");
}

#[test]
fn a_failed_exit_carries_its_code() {
    let (prog, args): (&str, &[&str]) = if cfg!(windows) {
        ("cmd", &["/c", "exit 3"])
    } else {
        ("sh", &["-c", "exit 3"])
    };
    let (_, result) = run(prog, args, None, true);
    let err = result.unwrap_err();
    assert_eq!(err.to_string(), "exit status 3");
    let exit = err.downcast_ref::<ExitError>().expect("an ExitError");
    assert_eq!(exit.exit_code(), 3);
}
