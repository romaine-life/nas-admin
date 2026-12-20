# nas-admin

Administers the NAS as its `automation` admin account, whose password is ix's secret
`nas/automation/password` (a birth brings it from the wad: OpenBao's `secret/nas/automation`) and
never typed or printed. The nas tool and router use it, and
[nascred](https://forgejo.romaine.life/romaine-life/nascred) signs logons in with it.

The world's component is C (ORD-327). The Rust it replaced and the older Go package are in git
history (ORD-368).

## What it gives

`include/nas_admin.h`:

- `nas_admin_password`: the automation account's password, from ix's secrets.
- `nas_admin_sudo`: a command as root on the NAS. The account signs in with this PC's key
  (`~/.ssh/nas_automation`), and sudo reads the password on stdin. The output comes back without
  the lines OpenSSH and sudo add to every call (`nas_admin_clean`).
- `nas_admin_login`, `nas_admin_call`, `nas_admin_logout`: DSM's web API.
- `nas_admin_setup_machine`: gives this PC the automation account's SSH key and the `nas-admin`
  host alias, and trusts the NAS's git shares. It signs in to the NAS once by password to install
  the key.
- `nas_admin_encode`, `nas_admin_query_escape`, `nas_admin_parse_params`, `nas_admin_has_host`,
  `nas_admin_quote`: the pieces of Go its users print and parse with.

Its errors are worded as the Go's were.

### Where the C differs from the Rust

- SSH is the world's own client, ix/ssh-world (kb `world-speaks-ssh`), not OpenSSH's `ssh` and
  `ssh-keygen` programs or russh. So:
  - Monocypher makes the key. The private file is written as ssh-keygen writes it, only its owner
    may read it (0600 on Unix), and `~/.ssh` is made if it is missing.
  - `nas_admin_sudo` and SetupMachine's last check sign in as `ssh -o BatchMode=yes nas-admin`
    did: host `nas` port 22, `~/.ssh/known_hosts` checked and never added to, the key
    `~/.ssh/nas_automation`, through ix/ssh-world's `ssh_world_batch_run`, the one batch run
    phone's commands use too (ORD-501). `~/.ssh/config` is not read, so an edited `nas-admin`
    alias has no effect.
  - Where ssh itself failed, its exit is still 255 and its words go where its stderr went, but
    the words are ssh-world's: for a refused key, "automation@nas: Permission denied (...)."; for
    the host's key, knownhosts' words, not OpenSSH's warning.
  - A remote command ended by a signal reads as exit 255, as OpenSSH's client gives it.
  - SetupMachine's sign-in by password reports a read that broke under it as "EOF" or the
    system's words, without Go's "read tcp <local>-><remote>:" before them.
- The host check needs no host key algorithm list: ssh-world offers ecdsa-sha2-nistp256 and
  ssh-ed25519, and the NAS's key is ECDSA P-256.
- git's trust of the NAS's shares is read and added through libgit2 in the user's global git
  config. A failure gives libgit2's words, not git's exit status. The share it names is its door `files`
  (`smb://NelsonNAS/files`, `doors.h`), to go: ix opens nothing on it.
- A file that can't be opened or read gives the platform's words ("can't open <path>: ..."), not
  Go's ("open <path>: ...").
- The comment on a new key names the PC by `gethostname` (`platform_hostname`).
- JSON that doesn't parse gives Go's "unexpected end of JSON input" when it is cut short, and
  yyjson's words otherwise. A string's invalid UTF-8 is kept as it came, not replaced with U+FFFD.
- Go's `IsPrint`, which the quoting uses, is ix/gotext's `gotext_is_print`, approximated:
  unassigned code points print as themselves.

## Run and test

The tests are `test/nas_admin_test.c`, on ix/builder's harness; the C suite (pipeline-templates
`suites/c`) builds them and runs them under the sanitizers. They cover `Clean`, the parameters,
the ssh config's Host lines, DSM's JSON against Go 1.26's words, the forms, and Go's quoting.
Nothing reaches the NAS.

The account's command path was also run once by hand against the NAS: SetupMachine's last check,
`echo nas-admin ok: $(whoami)`, signed in with this PC's key and the NAS's ECDSA host key checked
against known_hosts.

Until 2026-12-19 it also held a connection to the NAS for homesvc (`nas_admin_hold`, `nas_admin_held_run`,
`nas_admin_release`) and fed a command's stdin after sudo's password (`nas_admin_sudo_input`); they left ix with
homesvc (kb `homesvc-leaves-ix`), whose copy in genesis keeps them.

## How it ships

It is a world library: the nas tool and router link it, and every home PC gets it with
the world.
