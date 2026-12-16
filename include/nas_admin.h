// nas-admin: administers the NAS as its "automation" admin account, whose password is in OpenBao
// (secret/nas/automation) and never typed or printed. The nas tool, router and homesvc use it.
// Errors are worded as the Go package's were, which the Rust kept.
#ifndef NAS_ADMIN_H
#define NAS_ADMIN_H

#include <base.h>
#include <netclient.h>

// The NAS, by name, never the IP (the router's DHCP reservation).
#define NAS_ADMIN_HOST "nas"
// DSM's web API.
#define NAS_ADMIN_DSM "https://nas.home.romaine.life:5001/webapi/entry.cgi"

// ---- the automation account's password

// The password from OpenBao (secret/nas/automation) with this PC's device key, within 30 seconds
// (Password), appended to out.
STATUS enum status nas_admin_password(struct buf *out, struct buf *why);
// The same, ended where it is when cancel ends (PasswordContext).
STATUS enum status nas_admin_password_within(struct netclient_cancel *cancel, struct buf *out, struct buf *why);
// OpenBao's read of path, its answer appended to out; for tests to answer in its place (Go's baoRead).
typedef enum status nas_admin_bao_read(void *context, str path, struct buf *out, struct buf *why);
STATUS enum status nas_admin_password_with(nas_admin_bao_read *read, void *context, struct buf *out,
                                           struct buf *why);

// ---- commands on the NAS

// Copies in to out without the lines OpenSSH and sudo add to every call (the post-quantum warning,
// sudo's lecture), each line ended with "\n" (Clean). Lines are Go's bufio.Scanner's: a "\r"
// before the "\n" is dropped, and a line of a mebibyte or more ends the reading there.
void nas_admin_clean(str in, struct buf *out);

// How a command on the NAS failed, past why's words.
struct nas_admin_failure {
    bool exit; // the command ran and exited other than 0: Go's *exec.ExitError, why "exit status N"
    int code;  // its exit code then
};

// Runs command as root on the NAS as the automation account, signed in with this PC's key
// (~/.ssh/nas_automation), sudo fed the password on stdin; the output, cleaned, is appended to out.
// Only the command's first word runs under sudo, as with sudo itself.
STATUS enum status nas_admin_sudo(str command, struct buf *out, struct nas_admin_failure *failure, struct buf *why);
// The same with the password given.
STATUS enum status nas_admin_sudo_as(str password, str command, struct buf *out, struct nas_admin_failure *failure,
                                     struct buf *why);
// nas_admin_sudo with input on the command's stdin after sudo's password line (sudo reads the
// password a byte at a time, so the rest is the command's): homesvc deploy sends its build and a
// service's bundle so.
STATUS enum status nas_admin_sudo_input(str command, str input, struct buf *out, struct nas_admin_failure *failure,
                                        struct buf *why);
// The same with the password given.
STATUS enum status nas_admin_sudo_as_input(str password, str command, str input, struct buf *out,
                                           struct nas_admin_failure *failure, struct buf *why);

// ---- a held connection: one sign-in, then one script after another as root

struct nas_admin_held;

// Where and as whom: the real NAS is nas_admin_hold's.
struct nas_admin_where {
    str address;     // host:port
    str user;
    str identity;    // the private key's file: an unencrypted ed25519 key
    str known_hosts; // the host's key must be in it: an unknown or changed one is refused, never added
    str password;    // sudo's
};

// Signs in to the NAS as the automation account with this PC's key, its password from OpenBao. The
// connection is the caller's alone, one script at a time, to let go with nas_admin_release.
STATUS enum status nas_admin_hold(struct nas_admin_held **out, struct buf *why);
STATUS enum status nas_admin_hold_at(const struct nas_admin_where *at, struct nas_admin_held **out, struct buf *why);
// Runs script, sh's, as root on the NAS with input on its stdin, whole and unaltered; its stdout is
// appended to out as it came, every byte. status_ok says it ran to its end, *code then its exit. A
// failure says in why that its end wasn't heard: it may have run, in part or whole, or not at all. After one
// whose connection ended, every later run fails too.
//
// Neither script nor input is on a command line, so neither is in the NAS's log of sudo's commands or
// its process list. What the script writes to stderr is dropped unless it never began. A script may
// take as long as it likes: the NAS beats while it runs, and a minute without a word ends the wait.
STATUS enum status nas_admin_held_run(struct nas_admin_held *h, str script, str input, struct buf *out, int *code,
                                      struct buf *why);
// Says goodbye and frees it; nullptr does nothing.
void nas_admin_release(struct nas_admin_held *h);

// ---- DSM's web API

struct nas_admin_session {
    struct buf sid;
    struct buf token;
    struct buf url;
};

// key=value pairs: a later key's value replaces an earlier one's, in its place.
struct nas_admin_params {
    struct buf *keys;
    struct buf *values;
    size_t len;
    size_t cap;
};

void nas_admin_params_init(struct nas_admin_params *p);
void nas_admin_params_set(struct nas_admin_params *p, str key, str value);
// The value for key, if there is one.
bool nas_admin_params_get(const struct nas_admin_params *p, str key, str *value);
void nas_admin_params_drop(struct nas_admin_params *p);

// Signs in to DSM as the automation account (Login). s is initialized here, and is the caller's to
// drop either way.
STATUS enum status nas_admin_login(struct nas_admin_session *s, struct buf *why);
// Login at a DSM URL with the password given.
STATUS enum status nas_admin_login_at(str url, str password, struct nas_admin_session *s, struct buf *why);
// Runs one API method; params' values go as given (DSM wants them JSON-encoded: name='"tools"').
// DSM's JSON answer is appended to out as it came, the space around it trimmed (Go's
// json.RawMessage).
STATUS enum status nas_admin_call(const struct nas_admin_session *s, str api, str version, str method,
                                  const struct nas_admin_params *params, struct buf *out, struct buf *why);
// Signs out; its errors are dropped, as the Go's are.
void nas_admin_logout(const struct nas_admin_session *s);
void nas_admin_session_drop(struct nas_admin_session *s);

// Go's url.Values.Encode of params: keys sorted, each "key=value" query-escaped, joined by "&".
void nas_admin_encode(const struct nas_admin_params *params, struct buf *out);
// Go's url.QueryEscape: letters, digits and "-_.~" kept, a space as "+", every other byte as %XX.
void nas_admin_query_escape(str s, struct buf *out);
// Reads key=value arguments (ParseParams) into out, which the caller has initialized.
STATUS enum status nas_admin_parse_params(const str *args, size_t count, struct nas_admin_params *out,
                                          struct buf *why);

// ---- this PC

// The user's home, for ~/.ssh (HomeDir), appended to out; nothing when there is none.
void nas_admin_home_dir(struct buf *out);
// An ssh config names a host: a "Host" line (any case) listing it (hasHost).
bool nas_admin_has_host(str config, str name);
// Go's strconv.Quote, which the errors use.
void nas_admin_quote(str s, struct buf *out);

// The password, given to setup for its one sign-in by password; appended to out.
typedef enum status nas_admin_password_source(void *context, struct buf *out, struct buf *why);

// Gives this PC the automation account's SSH key and the nas-admin host alias, and trusts the NAS's
// git repos (SetupMachine), what it did appended to log. It signs in once with the password from
// OpenBao, so nothing is typed. Each step is skipped when already done.
STATUS enum status nas_admin_setup_machine(struct buf *log, struct nas_admin_failure *failure, struct buf *why);
// SetupMachine signing in to the SSH server at address (host:port) with the password source gives:
// the real NAS is nas:22 and OpenBao's password.
STATUS enum status nas_admin_setup_machine_at(struct buf *log, str address, nas_admin_password_source *password,
                                              void *context, struct nas_admin_failure *failure, struct buf *why);

#endif
