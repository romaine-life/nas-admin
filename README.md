# nas-admin

> A library of [ordos](https://forgejo.romaine.life/ix/ix): ordos is its first consumer,
> and what ordos needs decides a change here. Repositories outside ordos use it too, from
> `forgejo.romaine.life/ix/nas-admin`; what they need comes second.

Administers the NAS as its `automation` admin account, whose password is in OpenBao
(`secret/nas/automation`) and never typed or printed. The nas tool, router and homesvc use it, and
[nascred](https://forgejo.romaine.life/romaine-life/nascred) signs logons in with it.

It was at-home-tools' `nas` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)), then a Go package with this Rust crate
beside it (ATT-86) until log-ship and nascred, its last Go users, became Rust
([LOGSHIP-2](https://openproject.home.romaine.life/wp/LOGSHIP-2)). Its Go releases (up to v0.1.17)
keep their tags.

## Using it

```toml
nas-admin = { git = "https://forgejo.romaine.life/ix/nas-admin", tag = "<the latest release tag>" }
```

The library is named `nas_admin`. It has `password` and `password_ctx` (OpenBao through
auth-client's `bao_request_ctx`, `password` bounded at 30 seconds), `clean`, `sudo`, the DSM
`Session` (`login`, `call`, `logout`), `parse_params`, `home_dir`, `has_host` and
`setup_machine`, which signs in to the NAS once by password over SSH
([russh](https://crates.io/crates/russh)) to install this PC's key. `setup_machine` checks and
records the NAS's host key as Go's `knownhosts` did (`src/knownhosts.rs`), offers the host key
types in Go's order so the same key lands in `known_hosts`, and signs in as Go's ssh package did
("none" first, then the password). Programs (`ssh-keygen`, `git`, `ssh`) run with stdout and
stderr on one pipe and no stdin.

Where it differs from the Go package it replaced: text that isn't UTF-8 can't be a Rust string, so
`parse_params`, `has_host` and the form encoding take only UTF-8; russh has no DSA or ML-DSA keys,
so `setup_machine` neither offers those host key types nor reads them in `known_hosts`.

## Testing

`cargo test`; nothing reaches the NAS or OpenBao.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and programs outside the world take it by that git tag.
