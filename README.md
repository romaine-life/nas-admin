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
