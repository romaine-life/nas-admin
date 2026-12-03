# nas-admin

Administers the NAS as its `automation` admin account, whose password is in OpenBao
(`secret/nas/automation`) and never typed or printed. The nas tool, router and homesvc use it, and
[nascred](https://forgejo.romaine.life/romaine-life/nascred) signs logons in with it.

The package is still named `nas`; the repository is `nas-admin` because `nas` is the nas tool's.

It was at-home-tools' `nas` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)).

## Using it

```text
require forgejo.romaine.life/romaine-life/nas-admin v0.1.0
```

```go
import nas "forgejo.romaine.life/romaine-life/nas-admin"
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
Go stays until its last user has converted. It has `password` (OpenBao through
auth-client's `bao_request`), `clean`, `sudo`, the DSM `Session` (`login`, `call`,
`logout`), `parse_params`, `home_dir` and `has_host`. `SetupMachine`, which signs in to the
NAS by password over SSH to install this PC's key, is not converted yet.

Where it differs from the Go, by design: `password` has no context (the sign-in library
bounds the read); text that isn't UTF-8 can't be a Rust string, so `parse_params`,
`has_host` and the form encoding take only UTF-8; `quote` (Go's `strconv.Quote`, which the
errors use) keeps unassigned code points as written where Go escapes them.

`compare_record_test.go` records the Go's answers into `compare/cases.jsonl` when
`NAS_ADMIN_RECORD` is set (`NAS_ADMIN_RECORD=1 go test -run TestRecordForRust .`), and the
crate's `src/compare.rs` checks them on every `cargo test`.
