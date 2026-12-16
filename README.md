# nas-admin

Administers the NAS as its `automation` admin account, whose password is in OpenBao
(`secret/nas/automation`) and never typed or printed. The nas tool, router and homesvc use it, and
[nascred](https://forgejo.romaine.life/romaine-life/nascred) signs logons in with it.

The world's component is C (ORD-327). The Rust it replaced and the older Go package are in git
history (ORD-368).

## What it gives

`include/nas_admin.h`:

- `nas_admin_password`: the automation account's password from OpenBao, read with this PC's device
  key within 30 seconds.
- `nas_admin_sudo`: a command as root on the NAS. The account signs in with this PC's key
  (`~/.ssh/nas_automation`), and sudo reads the password on stdin. The output comes back without
  the lines OpenSSH and sudo add to every call (`nas_admin_clean`). `nas_admin_sudo_input`
  also sends bytes to the command's stdin after the password line, as homesvc deploy sends its
  build and a service's bundle.
- `nas_admin_hold`, `nas_admin_held_run`, `nas_admin_release`: one sign-in, then one `sh` script after
  another as root, each with its input, its stdout byte for byte, and its exit. The script and its
  input go on stdin, so the NAS's log of sudo's commands and its process list hold neither. A run
  says whether its end was heard. While a script runs the NAS beats every 15 seconds, so one may
  take hours and a NAS that has gone is still noticed within a minute. homesvc changes the NAS
  this way.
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
  config. A failure gives libgit2's words, not git's exit status.
- A file that can't be opened or read gives the platform's words ("can't open <path>: ..."), not
  Go's ("open <path>: ...").
- The comment on a new key names the PC by `gethostname` (`platform_hostname`).
- JSON that doesn't parse gives Go's "unexpected end of JSON input" when it is cut short, and
  yyjson's words otherwise. A string's invalid UTF-8 is kept as it came, not replaced with U+FFFD.
- Go's `IsPrint`, which the quoting uses, is approximated: unassigned code points print as
  themselves.

## Run and test

The tests are `test/nas_admin_test.c`, on anvil/builder's harness; the C suite (pipeline-templates
`suites/c`) builds them and runs them under the sanitizers. They cover `Clean`, the parameters,
the ssh config's Host lines, the password's read from a stand-in OpenBao, DSM's and OpenBao's JSON
against Go 1.26's words, the forms, and Go's quoting. Nothing reaches the NAS or OpenBao.

The account's command path was also run once by hand against the NAS: SetupMachine's last check,
`echo nas-admin ok: $(whoami)`, signed in with this PC's key and the NAS's ECDSA host key checked
against known_hosts.

The held connection is run against a real OpenSSH 8.2 sshd, cut at every step, by homesvc's tests
(`test/made_up_nas_sshd.sh` there); here only what it makes of stderr is tested.

## How it ships

It is a world library: the nas tool, router and homesvc link it, and every home PC gets it with
the world.
