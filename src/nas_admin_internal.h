// What nas-admin's files share.
#ifndef NAS_ADMIN_INTERNAL_H
#define NAS_ADMIN_INTERNAL_H

#include "../include/nas_admin.h"

#include <platform.h>
#include <ssh_world.h>
#include <stdckdint.h>
#include <string.h>

static inline size_t nas_admin_plus(size_t a, size_t b) {
    size_t r = 0;
    if (ckd_add(&r, a, b)) {
        fault("nas-admin: %zu + %zu overflows", a, b);
    }
    return r;
}

static inline size_t nas_admin_minus(size_t a, size_t b) {
    size_t r = 0;
    if (ckd_sub(&r, a, b)) {
        fault("nas-admin: %zu - %zu underflows", a, b);
    }
    return r;
}

// The next UTF-8 character of s at at, its length in *len; UINT32_MAX (length 1) for a byte that
// doesn't start one.
uint32_t nas_admin_utf8_next(str s, size_t at, size_t *len);
// Go's unicode.IsSpace.
bool nas_admin_space(uint32_t c);
// Go's strings.EqualFold of s with an ASCII word: each letter in either case, and Unicode's other
// letters that fold to it (U+017F for s, U+212A for k).
bool nas_admin_equal_fold(str s, str word);
// Go's strings.TrimSpace.
str nas_admin_trim_space(str s);

// The automation account's command on the NAS, as `ssh -o BatchMode=yes nas-admin <command>` ran
// it: host nas port 22, its key checked against ~/.ssh/known_hosts and never added, signed in with
// ~/.ssh/nas_automation, input on the command's stdin. Its stdout and stderr go to out together.
STATUS enum status nas_admin_ssh(str command, str input, struct buf *out, struct nas_admin_failure *failure,
                                 struct buf *why);

// ~/.ssh, or the file called name in it, appended to out.
void nas_admin_ssh_path(str name, struct buf *out);

// What a held run's stderr says: whether the script began, and the lines that are neither the beat nor
// the noise every call has, joined with " / ", appended to said.
bool nas_admin_held_said(str stderr_text, struct buf *said);

// OpenBao's answer for the password, read as Go reads it into struct { Data struct { Data struct {
// Password string } } }; the password replaces out's bytes.
STATUS enum status nas_admin_password_answer(str body, struct buf *password, struct buf *why);

// The answers DSM gives, read as Go's encoding/json reads them into the Go's structs.
STATUS enum status nas_admin_login_answer(str body, struct buf *sid, struct buf *token, struct buf *why);
STATUS enum status nas_admin_call_answer(str body, struct buf *out, struct buf *why);

#endif
