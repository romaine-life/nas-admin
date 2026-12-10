// The automation account's password, commands as root on the NAS, and the small pieces of Go the
// errors and the setup use.
#include "nas_admin_internal.h"

#include <authclient.h>

// Where OpenBao keeps the automation account's password.
#define NAS_ADMIN_PASSWORD_PATH "secret/data/nas/automation"
// How long nas_admin_password gives OpenBao's read (Go's passwordTimeout).
#define NAS_ADMIN_PASSWORD_MS 30000U
// Go's bufio.Scanner limit as Clean sets it: a longer line ends the reading.
#define NAS_ADMIN_MAX_LINE ((size_t)1 << 20U)

// ---- text as Go reads it

uint32_t nas_admin_utf8_next(str s, size_t at, size_t *len) {
    *len = 1;
    uint32_t b0 = (uint8_t)s.ptr[at];
    if (b0 < 0x80) {
        return b0;
    }
    size_t need = 0;
    uint32_t c = 0;
    uint32_t low = 0x80;
    uint32_t high = 0xBF; // the second byte's range, narrowed where an encoding would be overlong
    if (b0 >= 0xC2 && b0 <= 0xDF) {
        need = 1;
        c = b0 & 0x1FU;
    } else if (b0 >= 0xE0 && b0 <= 0xEF) {
        need = 2;
        c = b0 & 0x0FU;
        low = b0 == 0xE0 ? 0xA0 : 0x80;
        high = b0 == 0xED ? 0x9F : 0xBF; // no surrogates
    } else if (b0 >= 0xF0 && b0 <= 0xF4) {
        need = 3;
        c = b0 & 0x07U;
        low = b0 == 0xF0 ? 0x90 : 0x80;
        high = b0 == 0xF4 ? 0x8F : 0xBF;
    } else {
        return UINT32_MAX;
    }
    if (nas_admin_minus(s.len, at) <= need) {
        return UINT32_MAX;
    }
    for (size_t k = 1; k <= need; k++) {
        uint32_t b = (uint8_t)s.ptr[nas_admin_plus(at, k)];
        uint32_t lo = k == 1 ? low : 0x80;
        uint32_t hi = k == 1 ? high : 0xBF;
        if (b < lo || b > hi) {
            return UINT32_MAX;
        }
        c = (c << 6U) | (b & 0x3FU);
    }
    *len = nas_admin_plus(need, 1);
    return c;
}

bool nas_admin_space(uint32_t c) {
    return (c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680 ||
           (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000;
}

bool nas_admin_equal_fold(str s, str word) {
    size_t i = 0;
    for (size_t w = 0; w < word.len; w++) {
        if (i >= s.len) {
            return false;
        }
        char want = word.ptr[w];
        char lower = want >= 'A' && want <= 'Z' ? (char)(want - 'A' + 'a') : want;
        size_t n = 0;
        uint32_t c = nas_admin_utf8_next(s, i, &n);
        bool same = false;
        if (c < 0x80) {
            char got = (char)c;
            same = (got >= 'A' && got <= 'Z' ? (char)(got - 'A' + 'a') : got) == lower;
        } else {
            same = (c == 0x17F && lower == 's') || (c == 0x212A && lower == 'k');
        }
        if (!same) {
            return false;
        }
        i = nas_admin_plus(i, n);
    }
    return i == s.len;
}

str nas_admin_trim_space(str s) {
    size_t start = 0;
    while (start < s.len) {
        size_t n = 0;
        uint32_t c = nas_admin_utf8_next(s, start, &n);
        if (c == UINT32_MAX || !nas_admin_space(c)) {
            break;
        }
        start = nas_admin_plus(start, n);
    }
    size_t end = s.len;
    while (end > start) {
        // Back to the start of the last character.
        size_t at = nas_admin_minus(end, 1);
        while (at > start && ((uint8_t)s.ptr[at] & 0xC0U) == 0x80U) {
            at--;
        }
        size_t n = 0;
        uint32_t c = nas_admin_utf8_next(s, at, &n);
        if (c == UINT32_MAX || nas_admin_plus(at, n) != end || !nas_admin_space(c)) {
            break;
        }
        end = at;
    }
    return str_slice(s, start, nas_admin_minus(end, start));
}

// Go's strconv.IsPrint, but for the code points no Unicode version has assigned yet, which print
// here as themselves (README.md).
static bool nas_admin_printable(uint32_t c) {
    if (c < 0x80) {
        return c >= 0x20 && c < 0x7F;
    }
    if (c <= 0x9F || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200F) || (c >= 0x2028 && c <= 0x202F) ||
        (c >= 0x205F && c <= 0x206F) || c == 0x3000) {
        return false;
    }
    if (c == 0xAD || (c >= 0x600 && c <= 0x605) || c == 0x61C || c == 0x6DD || c == 0x70F || c == 0x890 ||
        c == 0x891 || c == 0x8E2 || c == 0x180E || c == 0xFEFF || (c >= 0xFFF9 && c <= 0xFFFB) || c == 0x110BD ||
        c == 0x110CD || (c >= 0x13430 && c <= 0x1343F) || (c >= 0x1BCA0 && c <= 0x1BCA3) ||
        (c >= 0x1D173 && c <= 0x1D17A) || c == 0xE0001 || (c >= 0xE0020 && c <= 0xE007F)) {
        return false;
    }
    if ((c >= 0xE000 && c <= 0xF8FF) || c >= 0xF0000) {
        return false;
    }
    if ((c >= 0xFDD0 && c <= 0xFDEF) || (c & 0xFFFEU) == 0xFFFEU) {
        return false;
    }
    return c <= 0x10FFFF;
}

void nas_admin_quote(str s, struct buf *out) {
    buf_put_byte(out, '"');
    size_t i = 0;
    while (i < s.len) {
        size_t n = 0;
        uint32_t c = nas_admin_utf8_next(s, i, &n);
        if (c == UINT32_MAX) {
            // Go decodes each byte that isn't UTF-8 on its own, as RuneError, and quotes it.
            buf_format(out, "\\x%02x", (unsigned)(uint8_t)s.ptr[i]);
        } else if (c == '"' || c == '\\') {
            buf_put_byte(out, '\\');
            buf_put_byte(out, (char)c);
        } else if (nas_admin_printable(c)) {
            buf_put(out, str_slice(s, i, n));
        } else if (c == 0x07) {
            buf_put(out, STR("\\a"));
        } else if (c == 0x08) {
            buf_put(out, STR("\\b"));
        } else if (c == 0x0C) {
            buf_put(out, STR("\\f"));
        } else if (c == '\n') {
            buf_put(out, STR("\\n"));
        } else if (c == '\r') {
            buf_put(out, STR("\\r"));
        } else if (c == '\t') {
            buf_put(out, STR("\\t"));
        } else if (c == 0x0B) {
            buf_put(out, STR("\\v"));
        } else if (c < 0x20 || c == 0x7F) {
            buf_format(out, "\\x%02x", (unsigned)c);
        } else if (c < 0x10000) {
            buf_format(out, "\\u%04x", (unsigned)c);
        } else {
            buf_format(out, "\\U%08x", (unsigned)c);
        }
        i = nas_admin_plus(i, n);
    }
    buf_put_byte(out, '"');
}

// ---- the password

STATUS static enum status nas_admin_bao(void *context, str path, struct buf *out, struct buf *why) {
    struct authclient_error err;
    if (authclient_bao_request(context, STR("GET"), path, STR(""), out, &err) != status_ok) {
        buf_put(why, error_text(&err.text));
        return status_failed;
    }
    return status_ok;
}

STATUS enum status nas_admin_password(struct buf *out, struct buf *why) {
    struct netclient_cancel *cancel = netclient_cancel_with_timeout(NAS_ADMIN_PASSWORD_MS);
    enum status s = nas_admin_password_within(cancel, out, why);
    netclient_cancel_unref(cancel);
    return s;
}

STATUS enum status nas_admin_password_within(struct netclient_cancel *cancel, struct buf *out, struct buf *why) {
    return nas_admin_password_with(nas_admin_bao, cancel, out, why);
}

STATUS enum status nas_admin_password_with(nas_admin_bao_read *read, void *context, struct buf *out,
                                           struct buf *why) {
    struct buf b;
    buf_init(&b, alloc_heap());
    struct buf e;
    buf_init(&e, alloc_heap());
    enum status s = read(context, STR(NAS_ADMIN_PASSWORD_PATH), &b, &e);
    if (s != status_ok) {
        buf_put(why, STR("reading secret/nas/automation from OpenBao: "));
        buf_put(why, buf_str(&e));
    }
    struct buf pw;
    buf_init(&pw, alloc_heap());
    if (s == status_ok && nas_admin_password_answer(buf_str(&b), &pw, &e) != status_ok) {
        buf_put(why, STR("OpenBao's answer for secret/nas/automation: "));
        buf_put(why, buf_str(&e));
        s = status_failed;
    }
    if (s == status_ok && pw.len == 0) {
        buf_put(why, STR("OpenBao secret/nas/automation has no password"));
        s = status_failed;
    }
    if (s == status_ok) {
        buf_put(out, buf_str(&pw));
    }
    buf_drop(&pw);
    buf_drop(&e);
    buf_drop(&b);
    return s;
}

// ---- commands on the NAS

// What OpenSSH and sudo print on every call: the post-quantum key exchange warning and sudo's
// first-use lecture.
static const char *const nas_admin_noise[] = {
    "post-quantum",       "openssh.com/pq",      "may need to be upgraded", "store now, decrypt later",
    "usual lecture",      "boils down to",       "Respect the privacy",     "Think before you type",
    "great power",
};

void nas_admin_clean(str in, struct buf *out) {
    size_t at = 0;
    while (at < in.len) {
        str rest = str_slice(in, at, nas_admin_minus(in.len, at));
        size_t nl = str_find(rest, STR("\n"));
        bool ended = nl < rest.len;
        size_t len = ended ? nl : rest.len;
        if (len >= NAS_ADMIN_MAX_LINE) {
            return; // bufio.ErrTooLong: Go's Scan stops.
        }
        str line = str_slice(rest, 0, len);
        at = nas_admin_plus(at, ended ? nas_admin_plus(len, 1) : len);
        if (line.len > 0 && line.ptr[nas_admin_minus(line.len, 1)] == '\r') {
            line = str_slice(line, 0, nas_admin_minus(line.len, 1));
        }
        bool noisy = false;
        for (size_t i = 0; i < sizeof nas_admin_noise / sizeof nas_admin_noise[0]; i++) {
            noisy = noisy || str_find(line, str_from(nas_admin_noise[i])) < line.len;
        }
        if (!noisy) {
            buf_put(out, line);
            buf_put_byte(out, '\n');
        }
    }
}

STATUS enum status nas_admin_sudo(str command, struct buf *out, struct nas_admin_failure *failure, struct buf *why) {
    return nas_admin_sudo_input(command, STR(""), out, failure, why);
}

STATUS enum status nas_admin_sudo_input(str command, str input, struct buf *out, struct nas_admin_failure *failure,
                                        struct buf *why) {
    *failure = (struct nas_admin_failure){0};
    struct buf pw;
    buf_init(&pw, alloc_heap());
    enum status s = nas_admin_password(&pw, why);
    if (s == status_ok) {
        s = nas_admin_sudo_as_input(buf_str(&pw), command, input, out, failure, why);
    }
    buf_drop(&pw);
    return s;
}

STATUS enum status nas_admin_sudo_as(str password, str command, struct buf *out, struct nas_admin_failure *failure,
                                     struct buf *why) {
    return nas_admin_sudo_as_input(password, command, STR(""), out, failure, why);
}

STATUS enum status nas_admin_sudo_as_input(str password, str command, str input, struct buf *out,
                                           struct nas_admin_failure *failure, struct buf *why) {
    struct buf line;
    buf_init(&line, alloc_heap());
    buf_put(&line, STR("sudo -S -p '' "));
    buf_put(&line, command);
    struct buf fed;
    buf_init(&fed, alloc_heap());
    buf_put(&fed, password);
    buf_put_byte(&fed, '\n');
    buf_put(&fed, input);
    struct buf raw;
    buf_init(&raw, alloc_heap());
    enum status s = nas_admin_ssh(buf_str(&line), buf_str(&fed), &raw, failure, why);
    nas_admin_clean(buf_str(&raw), out);
    buf_drop(&raw);
    buf_drop(&fed);
    buf_drop(&line);
    return s;
}

// ---- arguments and this PC

STATUS enum status nas_admin_parse_params(const str *args, size_t count, struct nas_admin_params *out,
                                          struct buf *why) {
    for (size_t i = 0; i < count; i++) {
        size_t eq = str_find(args[i], STR("="));
        if (eq == args[i].len || eq == 0) {
            nas_admin_quote(args[i], why);
            buf_put(why, STR(" is not key=value"));
            return status_failed;
        }
        size_t after = nas_admin_plus(eq, 1);
        nas_admin_params_set(out, str_slice(args[i], 0, eq),
                             str_slice(args[i], after, nas_admin_minus(args[i].len, after)));
    }
    return status_ok;
}

void nas_admin_home_dir(struct buf *out) {
#ifdef _WIN32
    (void)platform_env(platform_env_userprofile, out);
#else
    (void)platform_env(platform_env_home, out);
#endif
}

bool nas_admin_has_host(str config, str name) {
    size_t at = 0;
    while (at <= config.len) {
        str rest = str_slice(config, at, nas_admin_minus(config.len, at));
        size_t nl = str_find(rest, STR("\n"));
        str line = str_slice(rest, 0, nl);
        at = nas_admin_plus(at, nas_admin_plus(nl, 1));
        // Go's strings.Fields: runs of Unicode space between the words.
        size_t field = 0;
        bool host = false;
        size_t i = 0;
        while (i < line.len) {
            size_t n = 0;
            uint32_t c = nas_admin_utf8_next(line, i, &n);
            if (c != UINT32_MAX && nas_admin_space(c)) {
                i = nas_admin_plus(i, n);
                continue;
            }
            size_t start = i;
            while (i < line.len) {
                c = nas_admin_utf8_next(line, i, &n);
                if (c != UINT32_MAX && nas_admin_space(c)) {
                    break;
                }
                i = nas_admin_plus(i, n);
            }
            str word = str_slice(line, start, nas_admin_minus(i, start));
            if (field == 0) {
                host = nas_admin_equal_fold(word, STR("Host"));
            } else if (host && str_eq(word, name)) {
                return true;
            }
            field = nas_admin_plus(field, 1);
        }
    }
    return false;
}
