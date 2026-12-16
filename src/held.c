// A held connection to the NAS: signed in once, then one script after another run as root over it.
//
// What sudo is given is one fixed line (NAS_ADMIN_HELD_COMMAND), so the NAS's own log of sudo's commands never
// holds a script, or a secret in one. The script comes on stdin after the password, as base64 on a
// line of its own, and what follows it is the script's input, byte for byte.
//
// While a script runs the NAS writes a beat every few seconds, so one that says nothing for half an
// hour (docker compose pulling an image, a wait for the next log line) is told from a NAS that has
// gone: no wait here is longer than a few missed beats, whatever the script takes.
#include "nas_admin_internal.h"

// Between two beats, and how long nothing at all may come before the connection is given up.
#define NAS_ADMIN_HELD_BEAT "15"
#define NAS_ADMIN_HELD_WAIT_MS 60000U
// What the fixed line says on stderr, each on a line of its own: the script is about to run, and a beat.
#define NAS_ADMIN_HELD_BEGAN "ix-nas-began"
#define NAS_ADMIN_HELD_BEATS "ix-nas-beat"

// Lines before the script's are the password where sudo didn't ask for it. The beat holds no stdin or
// stdout of the script's, and its sleep no stderr, so nothing of it keeps the channel open at the end.
static const char nas_admin_held_command[] =
    "sudo -S -p '' sh -c '"
    "l=; while IFS= read -r l; do case $l in \"#ix \"*) break;; esac; l=; done; "
    "[ -n \"$l\" ] || exit 97; "
    "s=$(printf %s \"${l#????}\" | base64 -d) || exit 97; "
    "echo " NAS_ADMIN_HELD_BEGAN " >&2; "
    "(while sleep " NAS_ADMIN_HELD_BEAT " >/dev/null 2>&1; do echo " NAS_ADMIN_HELD_BEATS
    " >&2 || exit; done) </dev/null >/dev/null & b=$!; "
    "(eval \"$s\"); c=$?; "
    "{ kill $b; wait $b; } 2>/dev/null; exit $c'";

struct nas_admin_held {
    struct ssh_world_conn *conn;
    struct buf password;
    bool ended; // a run's end wasn't heard: nothing more goes over it
};

static void nas_admin_wipe(struct buf *b) {
    for (size_t i = 0; i < b->len; i++) {
        ((volatile char *)b->ptr)[i] = 0;
    }
}

// The host's key must be in known_hosts; an unknown or changed one is refused, never added.
static bool nas_admin_held_check(void *context, str address, str remote, str type, str blob, struct buf *why) {
    (void)type;
    return ssh_world_known_hosts_check(context, address, remote, blob, why) == ssh_world_host_known;
}

// Signs in with the key in the identity file.
STATUS static enum status nas_admin_held_sign_in(struct ssh_world_conn *c, const struct nas_admin_where *at,
                                                 struct buf *why) {
    struct buf file;
    buf_init(&file, alloc_heap());
    struct error err;
    struct ssh_world_key key = {0};
    enum status s = platform_file_read(at->identity, &file, &err);
    if (s != status_ok) {
        buf_put(why, error_text(&err));
    } else {
        s = ssh_world_key_read(buf_str(&file), &key, why);
    }
    nas_admin_wipe(&file);
    buf_drop(&file);
    if (s == status_ok) {
        struct ssh_world_auth a;
        ssh_world_auth_init(&a);
        s = ssh_world_auth_key(c, at->user, &key, &a, why);
        if (s == status_ok && !a.success) {
            buf_format(why, "%.*s@%.*s: Permission denied (%.*s).", (int)at->user.len, at->user.ptr,
                       (int)at->address.len, at->address.ptr, (int)a.methods.len, a.methods.ptr);
            s = status_failed;
        }
        ssh_world_auth_drop(&a);
    }
    ssh_world_key_wipe(&key);
    return s;
}

STATUS enum status nas_admin_hold_at(const struct nas_admin_where *at, struct nas_admin_held **out, struct buf *why) {
    *out = nullptr;
    struct buf file;
    buf_init(&file, alloc_heap());
    struct buf host_keys;
    buf_init(&host_keys, alloc_heap());
    struct error err;
    // A missing file knows no host, so it refuses every one.
    (void)platform_file_read(at->known_hosts, &file, &err);
    struct ssh_world_known_hosts *db = nullptr;
    struct ssh_world_conn *c = nullptr;
    enum status s = ssh_world_known_hosts_read(buf_str(&file), at->known_hosts, &db, why);
    if (s == status_ok) {
        ssh_world_known_hosts_order(db, at->address, &host_keys);
        const struct ssh_world_config config = {.address = at->address,
                                                .timeout_ms = NAS_ADMIN_HELD_WAIT_MS,
                                                .check = nas_admin_held_check,
                                                .check_context = db,
                                                .host_keys = buf_str(&host_keys)};
        s = ssh_world_connect(&config, &c, why);
    }
    if (s == status_ok) {
        s = nas_admin_held_sign_in(c, at, why);
    }
    ssh_world_known_hosts_free(db);
    buf_drop(&host_keys);
    buf_drop(&file);
    if (s != status_ok) {
        ssh_world_close(c);
        return status_failed;
    }
    struct nas_admin_held *h = ALLOC(alloc_heap(), struct nas_admin_held, 1);
    *h = (struct nas_admin_held){.conn = c};
    buf_init(&h->password, alloc_heap());
    buf_put(&h->password, at->password);
    *out = h;
    return status_ok;
}

STATUS enum status nas_admin_hold(struct nas_admin_held **out, struct buf *why) {
    *out = nullptr;
    struct buf password;
    buf_init(&password, alloc_heap());
    enum status s = nas_admin_password(&password, why);
    if (s == status_ok) {
        struct buf identity;
        buf_init(&identity, alloc_heap());
        struct buf known_hosts;
        buf_init(&known_hosts, alloc_heap());
        nas_admin_ssh_path(STR("nas_automation"), &identity);
        nas_admin_ssh_path(STR("known_hosts"), &known_hosts);
        const struct nas_admin_where at = {.address = STR(NAS_ADMIN_HOST ":22"),
                                           .user = STR("automation"),
                                           .identity = buf_str(&identity),
                                           .known_hosts = buf_str(&known_hosts),
                                           .password = buf_str(&password)};
        s = nas_admin_hold_at(&at, out, why);
        buf_drop(&known_hosts);
        buf_drop(&identity);
    }
    nas_admin_wipe(&password);
    buf_drop(&password);
    return s;
}

static void nas_admin_base64(str in, struct buf *out) {
    static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t bits = 0;
    unsigned held = 0;
    size_t wrote = 0;
    for (size_t i = 0; i < in.len; i++) {
        bits = (bits << 8U) | (uint8_t)in.ptr[i];
        held += 8;
        while (held >= 6) {
            held -= 6;
            buf_put_byte(out, abc[(bits >> held) & 0x3FU]);
            wrote = nas_admin_plus(wrote, 1);
        }
    }
    if (held > 0) {
        buf_put_byte(out, abc[(bits << (6U - held)) & 0x3FU]);
        wrote = nas_admin_plus(wrote, 1);
    }
    while (wrote % 4 != 0) {
        buf_put_byte(out, '=');
        wrote = nas_admin_plus(wrote, 1);
    }
}

bool nas_admin_held_said(str stderr_text, struct buf *said) {
    struct buf clean;
    buf_init(&clean, alloc_heap());
    nas_admin_clean(stderr_text, &clean);
    bool began = false;
    str rest = buf_str(&clean);
    while (rest.len > 0) {
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        size_t next = nl < rest.len ? nas_admin_plus(nl, 1) : rest.len;
        rest = str_slice(rest, next, nas_admin_minus(rest.len, next));
        if (str_eq(line, STR(NAS_ADMIN_HELD_BEGAN))) {
            began = true;
        } else if (line.len > 0 && !str_eq(line, STR(NAS_ADMIN_HELD_BEATS))) {
            if (said->len > 0) {
                buf_put(said, STR(" / "));
            }
            buf_put(said, line);
        }
    }
    buf_drop(&clean);
    return began;
}

STATUS enum status nas_admin_held_run(struct nas_admin_held *h, str script, str input, struct buf *out, int *code,
                                      struct buf *why) {
    *code = -1;
    if (h->ended) {
        buf_put(why, STR("the connection to the NAS ended"));
        return status_failed;
    }
    struct buf fed;
    buf_init(&fed, alloc_heap());
    buf_put(&fed, buf_str(&h->password));
    buf_put(&fed, STR("\n#ix "));
    nas_admin_base64(script, &fed);
    buf_put_byte(&fed, '\n');
    buf_put(&fed, input);
    struct buf words;
    buf_init(&words, alloc_heap());
    struct buf said;
    buf_init(&said, alloc_heap());
    struct buf err_out;
    buf_init(&err_out, alloc_heap());
    struct ssh_world_exit end;
    ssh_world_exit_init(&end);
    enum ssh_world_exec_failure how = ssh_world_exec_broken;
    enum status s =
        ssh_world_exec_split(h->conn, str_from(nas_admin_held_command), buf_str(&fed), out, &err_out, &end, &how, &words);
    bool began = nas_admin_held_said(buf_str(&err_out), &said);
    if (s != status_ok) {
        h->ended = true;
        buf_format(why, "the connection to the NAS ended: %.*s", (int)words.len, words.ptr);
    } else if (!end.has_status) {
        // Ended by a signal, or with no word of how: what it did isn't known.
        (void)ssh_world_exit_text(&end, why);
        s = status_failed;
    } else if (!began) {
        buf_format(why, "the NAS didn't run it as root (exit status %u): %.*s", end.status, (int)said.len, said.ptr);
        s = status_failed;
    } else {
        *code = (int)(end.status & 0xFFU);
    }
    ssh_world_exit_drop(&end);
    buf_drop(&err_out);
    buf_drop(&said);
    buf_drop(&words);
    nas_admin_wipe(&fed);
    buf_drop(&fed);
    return s;
}

void nas_admin_release(struct nas_admin_held *h) {
    if (h == nullptr) {
        return;
    }
    ssh_world_close(h->conn);
    nas_admin_wipe(&h->password);
    buf_drop(&h->password);
    ALLOC_DROP(alloc_heap(), h, 1);
}
