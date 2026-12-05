# nas-admin

> A library of [ordos](https://forgejo.romaine.life/ordos/ordos): ordos is its first consumer,
> and what ordos needs decides a change here. Repositories outside ordos use it too, from
> `forgejo.romaine.life/ordos/nas-admin`; what they need comes second.

Administers the NAS as its `automation` admin account, whose password is in OpenBao
(`secret/nas/automation`) and never typed or printed. The nas tool, router and homesvc use it, and
[nascred](https://forgejo.romaine.life/romaine-life/nascred) signs logons in with it.

The package is still named `nas`; the repository is `nas-admin` because `nas` is the nas tool's.

It was at-home-tools' `nas` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)).

## Using it

```text
require forgejo.romaine.life/ordos/nas-admin v0.1.0
```

```go
import nas "forgejo.romaine.life/ordos/nas-admin"
```

## Testing

`go test ./...`; nothing reaches the NAS or OpenBao.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves to
builds outside CI.

## The Rust crate

`rust/` is the package in Rust (ATT-86, part of ATT-52), its library named `nas_admin`; the
Go stays until its last user has converted. Go's string rules (`strconv.Quote`, `Fields`,
`EqualFold`, `TrimSpace`) come from [gostrings](https://forgejo.romaine.life/ordos/gostrings). It has `password` and `password_ctx`
(OpenBao through auth-client's `bao_request_ctx`, `password` bounded at 30 seconds as
Go's is), `clean`, `sudo`, the DSM `Session` (`login`, `call`, `logout`), `parse_params`,
`home_dir`, `has_host` and `setup_machine` (SetupMachine), which signs in to the NAS once by
password over SSH ([russh](https://crates.io/crates/russh)) to install this PC's key.
`setup_machine` checks and records the NAS's host key as Go's `knownhosts` does
(`src/knownhosts.rs` is that package's reading, matching and writing), offers the host key
types in Go's order so the same key lands in `known_hosts`, and signs in as Go's ssh
package does ("none" first, then the password). Programs (`ssh-keygen`, `git`, `ssh`) run
as Go's `exec` runs them: stdout and stderr one pipe where Go gives both one writer, no
stdin where Go gives none.

Where it differs from the Go, by design: text that isn't UTF-8 can't be a Rust string, so
`parse_params`, `has_host` and the form encoding take only UTF-8; russh has no DSA or ML-DSA keys, so `setup_machine` neither offers those host
key types nor reads them in `known_hosts`, where Go does.

`compare_record_test.go` and `compare_knownhosts_record_test.go` record the Go's answers
into `compare/cases.jsonl` and `compare/knownhosts.jsonl` when `NAS_ADMIN_RECORD` is set
(`NAS_ADMIN_RECORD=1 go test -run 'TestRecord' .`), and the crate's `src/compare.rs` checks
them on every `cargo test`.

`side_by_side_test.go` runs the Go and the crate (`rust/examples/side_by_side.rs`) on the
same cases and compares what each did: `SetupMachine` against a throwaway SSH server the
test starts, `Sudo` through a stand-in `ssh`, and DSM's sign-in, call and sign-out against a
stand-in DSM that records each request's bytes. `ssh`, `ssh-keygen` and `git` are the test
binary under those names, the home folder is a temporary one and the password a test one,
so nothing real is reached. It runs when `NAS_ADMIN_SIDE_BY_SIDE` names the built driver:

```bash
cargo build --manifest-path rust/Cargo.toml --example side_by_side
NAS_ADMIN_SIDE_BY_SIDE=target/debug/examples/side_by_side.exe go test -run TestSideBySide -v .
```
