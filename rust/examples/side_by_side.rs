//! The Rust half of side_by_side_test.go, which runs the Go in-process and this program
//! on the same case and compares what each did. Never run by hand: the test builds the
//! stand-ins it needs (a throwaway SSH server, a stand-in DSM, stand-in ssh, ssh-keygen
//! and git) and gives this program the case in its environment:
//!
//!     NAS_ADMIN_SBS_OP        setup | sudo | dsm
//!     NAS_ADMIN_SBS_BAO       OpenBao's answer for the password, as the Go's stand-in
//!                             baoRead gives it (a test password, never a real one)
//!     NAS_ADMIN_SBS_BAO_ERROR OpenBao's read error, if any
//!     NAS_ADMIN_SBS_ADDR      setup: the throwaway SSH server
//!     NAS_ADMIN_SBS_COMMAND   sudo: the command
//!     NAS_ADMIN_SBS_URL       dsm: the stand-in DSM
//!     NAS_ADMIN_SBS_CALL      dsm: the call, as JSON [api, version, method, {params}]
//!
//! It prints one JSON object: what the function wrote (hex) and its error.

use std::collections::HashMap;
use std::env::var;

fn main() {
    let answer = var("NAS_ADMIN_SBS_BAO").unwrap_or_default();
    let read_error = var("NAS_ADMIN_SBS_BAO_ERROR").unwrap_or_default();
    let password = || {
        nas_admin::password_with(|path, out| {
            if path != "secret/data/nas/automation" {
                return Err(format!("asked for {path}").into());
            }
            out.extend_from_slice(answer.as_bytes());
            if read_error.is_empty() {
                Ok(())
            } else {
                Err(read_error.clone().into())
            }
        })
    };
    let err = |r: Result<(), nas_admin::Error>| r.err().map(|e| e.to_string()).unwrap_or_default();
    let mut out = Vec::new();
    let mut result = serde_json::Map::new();
    match var("NAS_ADMIN_SBS_OP").unwrap_or_default().as_str() {
        "setup" => {
            let addr = var("NAS_ADMIN_SBS_ADDR").unwrap();
            let r = nas_admin::setup_machine_at(&mut out, &addr, password);
            result.insert("err".into(), err(r).into());
        }
        "sudo" => {
            let command = var("NAS_ADMIN_SBS_COMMAND").unwrap();
            let r = password().and_then(|pw| nas_admin::sudo_as(&pw, "ssh", &command, &mut out));
            result.insert("err".into(), err(r).into());
        }
        "dsm" => {
            let url = var("NAS_ADMIN_SBS_URL").unwrap();
            let call: (String, String, String, HashMap<String, String>) =
                serde_json::from_str(&var("NAS_ADMIN_SBS_CALL").unwrap()).unwrap();
            match password().and_then(|pw| nas_admin::Session::login_at(&url, &pw)) {
                Err(e) => {
                    result.insert("err".into(), e.to_string().into());
                }
                Ok(s) => {
                    match s.call(&call.0, &call.1, &call.2, &call.3) {
                        Ok(raw) => out = raw,
                        Err(e) => {
                            result.insert("callErr".into(), e.to_string().into());
                        }
                    }
                    s.logout();
                }
            }
        }
        op => panic!("unknown op {op:?}"),
    }
    let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
    result.insert("out".into(), hex.into());
    println!("{}", serde_json::Value::Object(result));
}
