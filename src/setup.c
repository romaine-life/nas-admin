// SetupMachine (setup.go): gives this PC the automation account's SSH key and the nas-admin host
// alias, and trusts the NAS's git repos, signing in to the NAS once by password over SSH to install
// the key. And the account's commands on the NAS, as `ssh -o BatchMode=yes nas-admin` ran them.
//
// The password: read from OpenBao into a buf on this call's frame, sent in the SSH sign-in
// (encrypted on the wire) and dropped when the sign-in ends, before the key is sent. It is never
// written to a file, a log, an argument or the environment.
#include "nas_admin_internal.h"

#include <libgit2_world.h>

#define NAS_ADMIN_USER "automation"

static const char nas_admin_ssh_config_entry[] = "\n"
                                                 "Host nas-admin\n"
                                                 "  HostName nas\n"
                                                 "  User automation\n"
                                                 "  IdentityFile ~/.ssh/nas_automation\n"
                                                 "  IdentitiesOnly yes\n";

// What git is told to trust: the NAS's shares, for any user.
#define NAS_ADMIN_TRUST "%(prefix)///NelsonNAS/files/*"

// The key goes to the NAS on stdin, so nothing in it is parsed by the NAS's shell.
static const char nas_admin_script[] =
    "mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && read -r key && { grep -qxF \"$key\" "
    "\"$HOME/.ssh/authorized_keys\" 2>/dev/null || echo \"$key\" >> \"$HOME/.ssh/authorized_keys\"; } && chmod 600 "
    "\"$HOME/.ssh/authorized_keys\"";

// Go's string(b) as printed: each byte that isn't UTF-8 as U+FFFD.
static void nas_admin_lossy(str s, struct buf *out) {
    size_t i = 0;
    while (i < s.len) {
        size_t n = 0;
        if (nas_admin_utf8_next(s, i, &n) == UINT32_MAX) {
            buf_put(out, STR("\xEF\xBF\xBD"));
        } else {
            buf_put(out, str_slice(s, i, n));
        }
        i = nas_admin_plus(i, n);
    }
}

// ~/.ssh and a file in it.
static void nas_admin_ssh_path(str name, struct buf *out) {
    struct buf home;
    buf_init(&home, alloc_heap());
    nas_admin_home_dir(&home);
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_path_join(&dir, buf_str(&home), STR(".ssh"));
    if (name.len == 0) {
        buf_put(out, buf_str(&dir));
    } else {
        platform_path_join(out, buf_str(&dir), name);
    }
    buf_drop(&dir);
    buf_drop(&home);
}

// ---- the account's commands, as OpenSSH's client ran them

struct nas_admin_strict {
    const struct ssh_world_known_hosts *db;
};

// BatchMode: a host known_hosts doesn't have with this key is refused, never asked about or added.
static bool nas_admin_strict_check(void *context, str address, str remote, str type, str blob, struct buf *why) {
    (void)type;
    const struct nas_admin_strict *s = context;
    return ssh_world_known_hosts_check(s->db, address, remote, blob, why) == ssh_world_host_known;
}

// ssh's own failure: its words where its stderr was, and its exit, 255.
STATUS static enum status nas_admin_ssh_failed(str words, struct buf *out, struct nas_admin_failure *failure,
                                               struct buf *why) {
    buf_put(out, words);
    buf_put_byte(out, '\n');
    *failure = (struct nas_admin_failure){.exit = true, .code = 255};
    buf_put(why, STR("exit status 255"));
    return status_failed;
}

STATUS enum status nas_admin_ssh(str command, str input, struct buf *out, struct nas_admin_failure *failure,
                                 struct buf *why) {
    *failure = (struct nas_admin_failure){0};
    struct buf words;
    buf_init(&words, alloc_heap());
    struct buf path;
    buf_init(&path, alloc_heap());
    struct buf file;
    buf_init(&file, alloc_heap());
    struct error err;
    // known_hosts: a missing file knows no host.
    nas_admin_ssh_path(STR("known_hosts"), &path);
    (void)platform_file_read(buf_str(&path), &file, &err);
    struct ssh_world_known_hosts *db = nullptr;
    enum status s = ssh_world_known_hosts_read(buf_str(&file), buf_str(&path), &db, &words);
    struct ssh_world_key key = {0};
    if (s == status_ok) {
        buf_clear(&path);
        buf_clear(&file);
        nas_admin_ssh_path(STR("nas_automation"), &path);
        if (platform_file_read(buf_str(&path), &file, &err) != status_ok) {
            buf_put(&words, error_text(&err));
            s = status_failed;
        } else {
            s = ssh_world_key_read(buf_str(&file), &key, &words);
        }
        if (file.len > 0) {
            memset(file.ptr, 0, file.len);
        }
    }
    struct ssh_world_conn *c = nullptr;
    if (s == status_ok) {
        struct nas_admin_strict strict = {.db = db};
        struct ssh_world_config config = {
            .address = STR(NAS_ADMIN_HOST ":22"), .check = nas_admin_strict_check, .check_context = &strict};
        s = ssh_world_connect(&config, &c, &words);
    }
    if (s == status_ok) {
        struct ssh_world_auth a;
        ssh_world_auth_init(&a);
        s = ssh_world_auth_key(c, STR(NAS_ADMIN_USER), &key, &a, &words);
        if (s == status_ok && !a.success) {
            buf_format(&words, NAS_ADMIN_USER "@" NAS_ADMIN_HOST ": Permission denied (%.*s).", (int)a.methods.len,
                       a.methods.ptr);
            s = status_failed;
        }
        ssh_world_auth_drop(&a);
    }
    ssh_world_key_wipe(&key);
    if (s != status_ok) {
        s = nas_admin_ssh_failed(buf_str(&words), out, failure, why);
    } else {
        struct ssh_world_exit exit;
        ssh_world_exit_init(&exit);
        enum ssh_world_exec_failure how = ssh_world_exec_broken;
        if (ssh_world_exec(c, command, input, out, &exit, &how, &words) != status_ok) {
            s = nas_admin_ssh_failed(buf_str(&words), out, failure, why);
        } else if (!exit.has_status) {
            // A signal, or no exit at all: OpenSSH's client exits 255.
            *failure = (struct nas_admin_failure){.exit = true, .code = 255};
            buf_put(why, STR("exit status 255"));
            s = status_failed;
        } else if (exit.status != 0) {
            *failure = (struct nas_admin_failure){.exit = true, .code = (int)(exit.status & 0xFFU)};
            buf_format(why, "exit status %d", failure->code);
            s = status_failed;
        }
        ssh_world_exit_drop(&exit);
    }
    if (c != nullptr) {
        ssh_world_close(c);
    }
    ssh_world_known_hosts_free(db);
    buf_drop(&file);
    buf_drop(&path);
    buf_drop(&words);
    return s;
}

// ---- the one sign-in by password

// The host's key checked as Go's callback does: an unknown host is added to known_hosts
// (accept-new), a changed one is refused.
struct nas_admin_accept_new {
    const struct ssh_world_known_hosts *db;
    str known_hosts;
};

static bool nas_admin_accept_new_check(void *context, str address, str remote, str type, str blob, struct buf *why) {
    const struct nas_admin_accept_new *a = context;
    struct buf verdict;
    buf_init(&verdict, alloc_heap());
    enum ssh_world_host_verdict v = ssh_world_known_hosts_check(a->db, address, remote, blob, &verdict);
    bool ok = v == ssh_world_host_known;
    if (v == ssh_world_host_unknown) {
        struct buf line;
        buf_init(&line, alloc_heap());
        ssh_world_known_hosts_line(address, type, blob, &line);
        buf_put_byte(&line, '\n');
        struct platform_file f;
        struct error err;
        if (platform_file_open(a->known_hosts, platform_open_append, &f, &err) != status_ok) {
            buf_put(why, error_text(&err));
        } else {
            ok = platform_file_write_all(f, buf_str(&line), &err) == status_ok;
            if (!ok) {
                buf_put(why, error_text(&err));
            }
            platform_file_close(&f);
        }
        buf_drop(&line);
    } else if (!ok) {
        buf_put(why, buf_str(&verdict));
    }
    buf_drop(&verdict);
    return ok;
}

// Go's client authentication with the methods SetupMachine gives it: "none" first, then the
// password while the server offers it.
STATUS static enum status nas_admin_authenticate(struct ssh_world_conn *c, str password, struct buf *why) {
    enum { nas_admin_max_tried = 64 }; // Go's maxAuthClientTried
    size_t tried = 0;
    size_t partial = 0;
    bool tried_password = false;
    struct buf tried_names;
    buf_init(&tried_names, alloc_heap());
    struct buf last_methods;
    buf_init(&last_methods, alloc_heap());
    struct buf err;
    buf_init(&err, alloc_heap());
    bool by_password = false;
    bool going = true;
    enum status result = status_failed;
    bool done = false;
    while (going && !done) {
        str m = by_password ? STR("password") : STR("none");
        struct ssh_world_auth a;
        ssh_world_auth_init(&a);
        buf_clear(&err);
        enum status s = by_password ? ssh_world_auth_password(c, STR(NAS_ADMIN_USER), password, &a, &err)
                                    : ssh_world_auth_none(c, STR(NAS_ADMIN_USER), &a, &err);
        bool have_methods = false;
        bool failed = false;
        if (s == status_ok && a.success) {
            result = status_ok;
            done = true;
        } else if (s != status_ok && str_eq(buf_str(&err), STR("EOF"))) {
            buf_put(why, STR("EOF"));
            done = true;
        } else {
            bool counted_partial = s == status_ok && a.partial;
            if (counted_partial) {
                partial = nas_admin_plus(partial, 1);
            } else {
                tried = nas_admin_plus(tried, 1);
                tried_password = tried_password || by_password;
                if (tried_names.len > 0) {
                    buf_put_byte(&tried_names, ' ');
                }
                buf_put(&tried_names, m);
            }
            if (s == status_ok) {
                have_methods = true;
                buf_clear(&last_methods);
                buf_put(&last_methods, buf_str(&a.methods));
            } else {
                failed = true;
            }
        }
        ssh_world_auth_drop(&a);
        if (done) {
            break;
        }
        (void)have_methods; // without new methods, the last ones stand, as in Go
        if (nas_admin_plus(partial, tried) > nas_admin_max_tried) {
            buf_format(why, "ssh: too many authentication attempts (%zu), aborting", nas_admin_plus(partial, tried));
            done = true;
            break;
        }
        bool offered = false;
        str methods = buf_str(&last_methods);
        size_t start = 0;
        for (size_t i = 0; i <= methods.len; i++) {
            if (i == methods.len || methods.ptr[i] == ',') {
                offered = offered || str_eq(str_slice(methods, start, nas_admin_minus(i, start)), STR("password"));
                start = nas_admin_plus(i, 1);
            }
        }
        by_password = !tried_password && offered;
        going = by_password;
        if (!going && failed) {
            buf_put(why, buf_str(&err));
            done = true;
        }
    }
    if (!done) {
        buf_format(why, "ssh: unable to authenticate, attempted methods [%.*s], no supported methods remain",
                   (int)tried_names.len, tried_names.ptr);
    }
    buf_drop(&err);
    buf_drop(&last_methods);
    buf_drop(&tried_names);
    return result;
}

// Runs the script with the key on its stdin, its combined output and exit read as Go's
// Session.CombinedOutput does.
STATUS static enum status nas_admin_add_key(struct ssh_world_conn *c, str public_key, struct buf *why) {
    struct buf input;
    buf_init(&input, alloc_heap());
    buf_put(&input, public_key);
    buf_put_byte(&input, '\n');
    struct buf out;
    buf_init(&out, alloc_heap());
    struct ssh_world_exit exit;
    ssh_world_exit_init(&exit);
    enum ssh_world_exec_failure how = ssh_world_exec_broken;
    struct buf e;
    buf_init(&e, alloc_heap());
    enum status s = ssh_world_exec(c, STR(nas_admin_script), buf_str(&input), &out, &exit, &how, &e);
    bool fail = false;
    if (s != status_ok) {
        fail = how != ssh_world_exec_rejected;
        if (!fail) {
            buf_put(why, buf_str(&e));
        }
    } else {
        fail = ssh_world_exit_text(&exit, &e);
        s = fail ? status_failed : status_ok;
    }
    if (fail) {
        buf_put(why, STR("adding the key on the NAS: "));
        buf_put(why, buf_str(&e));
        buf_put(why, STR(": "));
        nas_admin_lossy(buf_str(&out), why);
    }
    buf_drop(&e);
    ssh_world_exit_drop(&exit);
    buf_drop(&out);
    buf_drop(&input);
    return s;
}

// Appends public_key to automation's authorized_keys unless it's there, signing in by password.
STATUS static enum status nas_admin_authorize(str public_key, str known_hosts, str address,
                                              nas_admin_password_source *password, void *context, struct buf *why) {
    struct buf pw;
    buf_init(&pw, alloc_heap());
    if (password(context, &pw, why) != status_ok) {
        buf_drop(&pw);
        return status_failed;
    }
    struct error err;
    struct platform_file f;
    if (platform_file_open(known_hosts, platform_open_append, &f, &err) == status_ok) {
        platform_file_close(&f);
    }
    struct buf content;
    buf_init(&content, alloc_heap());
    struct ssh_world_known_hosts *db = nullptr;
    enum status s = platform_file_read(known_hosts, &content, &err);
    if (s != status_ok) {
        buf_put(why, error_text(&err));
    } else {
        s = ssh_world_known_hosts_read(buf_str(&content), known_hosts, &db, why);
    }
    struct ssh_world_conn *c = nullptr;
    struct buf e;
    buf_init(&e, alloc_heap());
    if (s == status_ok) {
        struct nas_admin_accept_new accept = {.db = db, .known_hosts = known_hosts};
        struct ssh_world_config config = {
            .address = address, .check = nas_admin_accept_new_check, .check_context = &accept};
        s = ssh_world_connect(&config, &c, &e);
        if (s != status_ok) {
            buf_put(why, STR("ssh " NAS_ADMIN_USER "@" NAS_ADMIN_HOST " by password: "));
            // Go's net.Dial's error comes as it is; the rest is the handshake's.
            if (!str_starts_with(buf_str(&e), STR("dial tcp"))) {
                buf_put(why, STR("ssh: handshake failed: "));
            }
            buf_put(why, buf_str(&e));
        }
    }
    if (s == status_ok) {
        buf_clear(&e);
        s = nas_admin_authenticate(c, buf_str(&pw), &e);
        if (s != status_ok) {
            buf_put(why, STR("ssh " NAS_ADMIN_USER "@" NAS_ADMIN_HOST " by password: ssh: handshake failed: "));
            buf_put(why, buf_str(&e));
        }
    }
    memset(pw.ptr, 0, pw.len);
    buf_drop(&pw);
    if (s == status_ok) {
        s = nas_admin_add_key(c, public_key, why);
    }
    if (c != nullptr) {
        ssh_world_close(c);
    }
    buf_drop(&e);
    ssh_world_known_hosts_free(db);
    buf_drop(&content);
    return s;
}

// ---- the key, the alias and git's trust

// Makes the key ssh-keygen -q -t ed25519 -N "" -C <comment> -f <path> made: the private file only
// its owner reads, and the public line beside it.
STATUS static enum status nas_admin_make_key(str path, struct buf *why) {
    struct error err;
    struct buf comment;
    buf_init(&comment, alloc_heap());
    buf_put(&comment, STR("automation@NelsonNAS ("));
    platform_hostname(&comment);
    buf_put_byte(&comment, ')');
    struct ssh_world_key k;
    enum status s = ssh_world_key_generate(&k, &err);
    uint32_t check = 0;
    if (s == status_ok) {
        s = platform_random(&check, sizeof check, &err);
    }
    struct buf priv;
    buf_init(&priv, alloc_heap());
    struct buf pub;
    buf_init(&pub, alloc_heap());
    struct buf pub_path;
    buf_init(&pub_path, alloc_heap());
    if (s == status_ok) {
        (void)platform_dir_create_all(platform_path_parent(path), &err);
        ssh_world_key_private_file(&k, buf_str(&comment), check, &priv);
        ssh_world_key_public_line(&k, buf_str(&comment), &pub);
        struct platform_file f;
        s = platform_file_open(path, platform_open_private, &f, &err);
        if (s == status_ok) {
            s = platform_file_write_all(f, buf_str(&priv), &err);
            platform_file_close(&f);
        }
    }
    if (s == status_ok) {
        buf_put(&pub_path, path);
        buf_put(&pub_path, STR(".pub"));
        s = platform_file_write(buf_str(&pub_path), buf_str(&pub), &err);
    }
    if (s != status_ok) {
        buf_put(why, STR("ssh-keygen: "));
        buf_put(why, error_text(&err));
    }
    ssh_world_key_wipe(&k);
    if (priv.len > 0) {
        memset(priv.ptr, 0, priv.len);
    }
    buf_drop(&pub_path);
    buf_drop(&pub);
    buf_drop(&priv);
    buf_drop(&comment);
    return s;
}

static int nas_admin_seen_trust(const git_config_entry *entry, void *payload) {
    bool *seen = payload;
    *seen = *seen || str_find(str_from(entry->value), STR("//NelsonNAS/files/*")) < strlen(entry->value);
    return 0;
}

// git config --global: the user's global file, made where git makes it when there is none.
STATUS static enum status nas_admin_trust(struct buf *log, struct buf *why) {
    libgit2_world_start();
    git_buf found = {0};
    struct buf path;
    buf_init(&path, alloc_heap());
    if (git_config_find_global(&found) == 0) {
        buf_put(&path, str_from(found.ptr));
    } else {
        struct buf home;
        buf_init(&home, alloc_heap());
        nas_admin_home_dir(&home);
        platform_path_join(&path, buf_str(&home), STR(".gitconfig"));
        buf_drop(&home);
    }
    git_buf_dispose(&found);
    buf_put_byte(&path, '\0');
    git_config *cfg = nullptr;
    enum status s = status_ok;
    if (git_config_open_ondisk(&cfg, path.ptr) != 0) {
        s = status_failed;
    }
    bool seen = false;
    if (s == status_ok) {
        int r = git_config_get_multivar_foreach(cfg, "safe.directory", nullptr, nas_admin_seen_trust, &seen);
        s = r == 0 || r == GIT_ENOTFOUND ? status_ok : status_failed;
    }
    if (s == status_ok && !seen) {
        // A pattern no value has: the value is added, as git config --add adds it.
        s = git_config_set_multivar(cfg, "safe.directory", "^%\\(prefix\\)///NelsonNAS/files/\\*$", NAS_ADMIN_TRUST) == 0
                ? status_ok
                : status_failed;
        if (s == status_ok) {
            buf_put(log, STR("git trusts " NAS_ADMIN_TRUST "\n"));
        }
    }
    if (s != status_ok) {
        buf_put(why, STR("git safe.directory: "));
        buf_put(why, libgit2_world_last_error());
    }
    git_config_free(cfg);
    buf_drop(&path);
    return s;
}

STATUS static enum status nas_admin_openbao(void *context, struct buf *out, struct buf *why) {
    (void)context;
    return nas_admin_password(out, why);
}

STATUS enum status nas_admin_setup_machine(struct buf *log, struct nas_admin_failure *failure, struct buf *why) {
    return nas_admin_setup_machine_at(log, STR(NAS_ADMIN_HOST ":22"), nas_admin_openbao, nullptr, failure, why);
}

STATUS enum status nas_admin_setup_machine_at(struct buf *log, str address, nas_admin_password_source *password,
                                              void *context, struct nas_admin_failure *failure, struct buf *why) {
    *failure = (struct nas_admin_failure){0};
    struct buf key;
    buf_init(&key, alloc_heap());
    nas_admin_ssh_path(STR("nas_automation"), &key);
    enum status s = status_ok;
    if (!platform_file_exists(buf_str(&key))) {
        s = nas_admin_make_key(buf_str(&key), why);
        if (s == status_ok) {
            buf_format(log, "made %.*s\n", (int)key.len, key.ptr);
        }
    }
    struct buf pub_path;
    buf_init(&pub_path, alloc_heap());
    buf_put(&pub_path, buf_str(&key));
    buf_put(&pub_path, STR(".pub"));
    struct buf pub;
    buf_init(&pub, alloc_heap());
    struct error err;
    if (s == status_ok && platform_file_read(buf_str(&pub_path), &pub, &err) != status_ok) {
        buf_put(why, error_text(&err));
        s = status_failed;
    }
    struct buf known_hosts;
    buf_init(&known_hosts, alloc_heap());
    nas_admin_ssh_path(STR("known_hosts"), &known_hosts);
    if (s == status_ok) {
        s = nas_admin_authorize(nas_admin_trim_space(buf_str(&pub)), buf_str(&known_hosts), address, password, context,
                                why);
    }

    struct buf cfg;
    buf_init(&cfg, alloc_heap());
    nas_admin_ssh_path(STR("config"), &cfg);
    struct buf b;
    buf_init(&b, alloc_heap());
    if (s == status_ok) {
        (void)platform_file_read(buf_str(&cfg), &b, &err);
        if (!nas_admin_has_host(buf_str(&b), STR("nas-admin"))) {
            struct platform_file f;
            s = platform_file_open(buf_str(&cfg), platform_open_append, &f, &err);
            if (s == status_ok) {
                s = platform_file_write_all(f, (str){nas_admin_ssh_config_entry, sizeof nas_admin_ssh_config_entry - 1},
                                            &err);
                platform_file_close(&f);
            }
            if (s != status_ok) {
                buf_put(why, error_text(&err));
            } else {
                buf_format(log, "added Host nas-admin to %.*s\n", (int)cfg.len, cfg.ptr);
            }
        }
    }
    if (s == status_ok) {
        s = nas_admin_trust(log, why);
    }
    if (s == status_ok) {
        struct buf out;
        buf_init(&out, alloc_heap());
        s = nas_admin_ssh(STR("echo nas-admin ok: $(whoami)"), STR(""), &out, failure, why);
        nas_admin_clean(buf_str(&out), log);
        buf_drop(&out);
    }
    buf_drop(&b);
    buf_drop(&cfg);
    buf_drop(&known_hosts);
    buf_drop(&pub);
    buf_drop(&pub_path);
    buf_drop(&key);
    return s;
}
