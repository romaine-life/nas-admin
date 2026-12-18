// DSM's web API (Session), and the JSON DSM and OpenBao answer with, read as Go's encoding/json
// reads it into the Go's anonymous structs: a key matches a field in any case, a later key wins,
// null leaves a field as it was, and the first value of the wrong kind is the error, in Go's words.
#include "nas_admin_internal.h"
#include "nas_admin_doors.h"

#include <yyjson.h>

// ---- Go's json.Unmarshal into a struct

struct nas_admin_decode {
    struct buf *why;
    bool failed;
};

// Go's name for a value's kind in an UnmarshalTypeError.
static str nas_admin_kind(yyjson_val *v) {
    if (yyjson_is_obj(v)) {
        return STR("object");
    }
    if (yyjson_is_arr(v)) {
        return STR("array");
    }
    if (yyjson_is_str(v)) {
        return STR("string");
    }
    if (yyjson_is_bool(v)) {
        return STR("bool");
    }
    return STR("number");
}

// The first wrong value is the error; Go reads on, and keeps the first.
static void nas_admin_wrong(struct nas_admin_decode *d, str kind, const char *field, const char *type) {
    if (d->failed) {
        return;
    }
    d->failed = true;
    if (field == nullptr) {
        buf_format(d->why, "json: cannot unmarshal %.*s into Go value of type %s", (int)kind.len, kind.ptr, type);
        return;
    }
    buf_format(d->why, "json: cannot unmarshal %.*s into Go struct field %s of type %s", (int)kind.len, kind.ptr, field,
               type);
}

// A struct's value: the object, or null for null (the struct left as it was) and for a wrong kind.
static yyjson_val *nas_admin_struct(struct nas_admin_decode *d, yyjson_val *v, const char *field, const char *type) {
    if (yyjson_is_null(v)) {
        return nullptr;
    }
    if (!yyjson_is_obj(v)) {
        nas_admin_wrong(d, nas_admin_kind(v), field, type);
        return nullptr;
    }
    return v;
}

static str nas_admin_json_str(yyjson_val *v) {
    return (str){yyjson_get_str(v), yyjson_get_len(v)};
}

static void nas_admin_string(struct nas_admin_decode *d, yyjson_val *v, const char *field, struct buf *out) {
    if (yyjson_is_null(v)) {
        return;
    }
    if (!yyjson_is_str(v)) {
        nas_admin_wrong(d, nas_admin_kind(v), field, "string");
        return;
    }
    buf_clear(out);
    buf_put(out, nas_admin_json_str(v));
}

static void nas_admin_bool(struct nas_admin_decode *d, yyjson_val *v, const char *field, bool *out) {
    if (yyjson_is_null(v)) {
        return;
    }
    if (!yyjson_is_bool(v)) {
        nas_admin_wrong(d, nas_admin_kind(v), field, "bool");
        return;
    }
    *out = yyjson_get_bool(v);
}

// Go's int from a JSON number as written: an integer that fits, else "number <as written>".
static void nas_admin_int(struct nas_admin_decode *d, yyjson_val *v, const char *field, int64_t *out) {
    if (yyjson_is_null(v)) {
        return;
    }
    if (!yyjson_is_raw(v)) {
        nas_admin_wrong(d, nas_admin_kind(v), field, "int");
        return;
    }
    str text = (str){yyjson_get_raw(v), yyjson_get_len(v)};
    bool negative = text.len > 0 && text.ptr[0] == '-';
    uint64_t magnitude = 0;
    bool ok = text.len > (negative ? 1U : 0U);
    for (size_t i = negative ? 1 : 0; ok && i < text.len; i++) {
        char c = text.ptr[i];
        ok = c >= '0' && c <= '9' && !ckd_mul(&magnitude, magnitude, 10U) &&
             !ckd_add(&magnitude, magnitude, (uint64_t)(c - '0'));
    }
    uint64_t limit = negative ? (uint64_t)INT64_MAX + 1U : (uint64_t)INT64_MAX;
    if (!ok || magnitude > limit) {
        if (!d->failed) {
            d->failed = true;
            buf_format(d->why, "json: cannot unmarshal number %.*s into Go struct field %s of type int", (int)text.len,
                       text.ptr, field);
        }
        return;
    }
    *out = negative ? (int64_t)(0U - magnitude) : (int64_t)magnitude;
}

// The key of a pair, for matching a field's name.
static str nas_admin_key(yyjson_val *k) {
    return nas_admin_json_str(k);
}

// Parses body as Go's json.Unmarshal checks it first, whole: Go's words for input cut short.
STATUS static enum status nas_admin_parse(str body, yyjson_doc **out, struct buf *why) {
    yyjson_read_err e;
    *out = yyjson_read_opts((char *)body.ptr, body.len, YYJSON_READ_NUMBER_AS_RAW | YYJSON_READ_ALLOW_INVALID_UNICODE,
                            nullptr, &e);
    if (*out != nullptr) {
        return status_ok;
    }
    bool blank = true;
    for (size_t i = 0; i < body.len; i++) {
        char c = body.ptr[i];
        blank = blank && (c == ' ' || c == '\t' || c == '\n' || c == '\r');
    }
    if (blank || e.code == YYJSON_READ_ERROR_UNEXPECTED_END || e.code == YYJSON_READ_ERROR_EMPTY_CONTENT) {
        buf_put(why, STR("unexpected end of JSON input"));
    } else {
        buf_format(why, "%s at byte %zu", e.msg, e.pos);
    }
    return status_failed;
}

// ---- OpenBao's answer: struct { Data struct { Data struct { Password string } } }

#define NAS_ADMIN_SECRET "struct { Password string }"
#define NAS_ADMIN_SECRET_DATA "struct { Data " NAS_ADMIN_SECRET " }"
#define NAS_ADMIN_SECRET_ANSWER "struct { Data " NAS_ADMIN_SECRET_DATA " }"

static void nas_admin_secret(struct nas_admin_decode *d, yyjson_val *v, struct buf *password) {
    yyjson_val *o = nas_admin_struct(d, v, ".Data.Data", NAS_ADMIN_SECRET);
    yyjson_val *k = nullptr;
    yyjson_val *x = nullptr;
    size_t i = 0;
    size_t n = 0;
    if (o != nullptr) {
        yyjson_obj_foreach(o, i, n, k, x) {
            if (nas_admin_equal_fold(nas_admin_key(k), STR("Password"))) {
                nas_admin_string(d, x, ".Data.Data.Password", password);
            }
        }
    }
}

static void nas_admin_secret_data(struct nas_admin_decode *d, yyjson_val *v, struct buf *password) {
    yyjson_val *o = nas_admin_struct(d, v, ".Data", NAS_ADMIN_SECRET_DATA);
    yyjson_val *k = nullptr;
    yyjson_val *x = nullptr;
    size_t i = 0;
    size_t n = 0;
    if (o != nullptr) {
        yyjson_obj_foreach(o, i, n, k, x) {
            if (nas_admin_equal_fold(nas_admin_key(k), STR("Data"))) {
                nas_admin_secret(d, x, password);
            }
        }
    }
}

STATUS enum status nas_admin_password_answer(str body, struct buf *password, struct buf *why) {
    yyjson_doc *doc = nullptr;
    if (nas_admin_parse(body, &doc, why) != status_ok) {
        return status_failed;
    }
    struct nas_admin_decode d = {.why = why};
    yyjson_val *o = nas_admin_struct(&d, yyjson_doc_get_root(doc), nullptr, NAS_ADMIN_SECRET_ANSWER);
    yyjson_val *k = nullptr;
    yyjson_val *x = nullptr;
    size_t i = 0;
    size_t n = 0;
    if (o != nullptr) {
        yyjson_obj_foreach(o, i, n, k, x) {
            if (nas_admin_equal_fold(nas_admin_key(k), STR("Data"))) {
                nas_admin_secret_data(&d, x, password);
            }
        }
    }
    yyjson_doc_free(doc);
    return d.failed ? status_failed : status_ok;
}

// ---- DSM's answer to a login: struct { Success bool; Data struct { Sid, Synotoken string }; Error struct { Code int } }

#define NAS_ADMIN_LOGIN_DATA "struct { Sid string; Synotoken string }"
#define NAS_ADMIN_LOGIN_ERROR "struct { Code int }"
#define NAS_ADMIN_LOGIN                                                                                                \
    "struct { Success bool; Data " NAS_ADMIN_LOGIN_DATA "; Error " NAS_ADMIN_LOGIN_ERROR " }"

STATUS enum status nas_admin_login_answer(str body, struct buf *sid, struct buf *token, struct buf *why) {
    yyjson_doc *doc = nullptr;
    if (nas_admin_parse(body, &doc, why) != status_ok) {
        return status_failed;
    }
    struct nas_admin_decode d = {.why = why};
    bool success = false;
    int64_t code = 0;
    yyjson_val *o = nas_admin_struct(&d, yyjson_doc_get_root(doc), nullptr, NAS_ADMIN_LOGIN);
    yyjson_val *k = nullptr;
    yyjson_val *x = nullptr;
    size_t i = 0;
    size_t n = 0;
    if (o != nullptr) {
        yyjson_obj_foreach(o, i, n, k, x) {
            str key = nas_admin_key(k);
            if (nas_admin_equal_fold(key, STR("Success"))) {
                nas_admin_bool(&d, x, ".Success", &success);
            } else if (nas_admin_equal_fold(key, STR("Data"))) {
                yyjson_val *data = nas_admin_struct(&d, x, ".Data", NAS_ADMIN_LOGIN_DATA);
                yyjson_val *k2 = nullptr;
                yyjson_val *x2 = nullptr;
                size_t i2 = 0;
                size_t n2 = 0;
                yyjson_obj_foreach(data, i2, n2, k2, x2) {
                    if (nas_admin_equal_fold(nas_admin_key(k2), STR("Sid"))) {
                        nas_admin_string(&d, x2, ".Data.Sid", sid);
                    } else if (nas_admin_equal_fold(nas_admin_key(k2), STR("Synotoken"))) {
                        nas_admin_string(&d, x2, ".Data.Synotoken", token);
                    }
                }
            } else if (nas_admin_equal_fold(key, STR("Error"))) {
                yyjson_val *error = nas_admin_struct(&d, x, ".Error", NAS_ADMIN_LOGIN_ERROR);
                yyjson_val *k2 = nullptr;
                yyjson_val *x2 = nullptr;
                size_t i2 = 0;
                size_t n2 = 0;
                yyjson_obj_foreach(error, i2, n2, k2, x2) {
                    if (nas_admin_equal_fold(nas_admin_key(k2), STR("Code"))) {
                        nas_admin_int(&d, x2, ".Error.Code", &code);
                    }
                }
            }
        }
    }
    yyjson_doc_free(doc);
    if (d.failed) {
        return status_failed;
    }
    if (!success) {
        buf_format(why, "DSM login failed: %lld", (long long)code);
        return status_failed;
    }
    return status_ok;
}

// DSM's answer to a call as Go's json.RawMessage takes it: checked as JSON, then the value as
// written, without the space around it.
STATUS enum status nas_admin_call_answer(str body, struct buf *out, struct buf *why) {
    yyjson_doc *doc = nullptr;
    if (nas_admin_parse(body, &doc, why) != status_ok) {
        return status_failed;
    }
    yyjson_doc_free(doc);
    size_t start = 0;
    size_t end = body.len;
    while (start < end && strchr(" \t\n\r", body.ptr[start]) != nullptr) {
        start = nas_admin_plus(start, 1);
    }
    while (end > start && strchr(" \t\n\r", body.ptr[nas_admin_minus(end, 1)]) != nullptr) {
        end = nas_admin_minus(end, 1);
    }
    buf_put(out, str_slice(body, start, nas_admin_minus(end, start)));
    return status_ok;
}

// ---- key=value pairs

void nas_admin_params_init(struct nas_admin_params *p) {
    *p = (struct nas_admin_params){0};
}

void nas_admin_params_set(struct nas_admin_params *p, str key, str value) {
    for (size_t i = 0; i < p->len; i++) {
        if (str_eq(buf_str(&p->keys[i]), key)) {
            buf_clear(&p->values[i]);
            buf_put(&p->values[i], value);
            return;
        }
    }
    if (p->len == p->cap) {
        size_t cap = p->cap == 0 ? 8 : nas_admin_plus(p->cap, p->cap);
        if (p->cap == 0) {
            p->keys = ALLOC(alloc_heap(), struct buf, cap);
            p->values = ALLOC(alloc_heap(), struct buf, cap);
        } else {
            p->keys = ALLOC_RESIZE(alloc_heap(), p->keys, p->cap, cap);
            p->values = ALLOC_RESIZE(alloc_heap(), p->values, p->cap, cap);
        }
        p->cap = cap;
    }
    buf_init(&p->keys[p->len], alloc_heap());
    buf_put(&p->keys[p->len], key);
    buf_init(&p->values[p->len], alloc_heap());
    buf_put(&p->values[p->len], value);
    p->len = nas_admin_plus(p->len, 1);
}

bool nas_admin_params_get(const struct nas_admin_params *p, str key, str *value) {
    for (size_t i = 0; i < p->len; i++) {
        if (str_eq(buf_str(&p->keys[i]), key)) {
            *value = buf_str(&p->values[i]);
            return true;
        }
    }
    return false;
}

void nas_admin_params_drop(struct nas_admin_params *p) {
    for (size_t i = 0; i < p->len; i++) {
        buf_drop(&p->keys[i]);
        buf_drop(&p->values[i]);
    }
    ALLOC_DROP(alloc_heap(), p->keys, p->cap);
    ALLOC_DROP(alloc_heap(), p->values, p->cap);
    *p = (struct nas_admin_params){0};
}

void nas_admin_query_escape(str s, struct buf *out) {
    for (size_t i = 0; i < s.len; i++) {
        char c = s.ptr[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~') {
            buf_put_byte(out, c);
        } else if (c == ' ') {
            buf_put_byte(out, '+');
        } else {
            buf_format(out, "%%%02X", (unsigned)(uint8_t)c);
        }
    }
}

void nas_admin_encode(const struct nas_admin_params *params, struct buf *out) {
    // The keys' order, sorted by their bytes; a key is there once.
    size_t *order = ALLOC(alloc_heap(), size_t, params->len == 0 ? 1 : params->len);
    for (size_t i = 0; i < params->len; i++) {
        size_t j = i;
        while (j > 0 && str_compare(buf_str(&params->keys[order[j - 1]]), buf_str(&params->keys[i])) > 0) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = i;
    }
    for (size_t i = 0; i < params->len; i++) {
        if (i > 0) {
            buf_put_byte(out, '&');
        }
        nas_admin_query_escape(buf_str(&params->keys[order[i]]), out);
        buf_put_byte(out, '=');
        nas_admin_query_escape(buf_str(&params->values[order[i]]), out);
    }
    ALLOC_DROP(alloc_heap(), order, params->len == 0 ? 1 : params->len);
}

// ---- the session

static void nas_admin_session_init(struct nas_admin_session *s, str url) {
    buf_init(&s->sid, alloc_heap());
    buf_init(&s->token, alloc_heap());
    buf_init(&s->url, alloc_heap());
    buf_put(&s->url, url);
}

void nas_admin_session_drop(struct nas_admin_session *s) {
    buf_drop(&s->sid);
    buf_drop(&s->token);
    buf_drop(&s->url);
}

// One POST of a form to DSM: its answer's body, or Go's error for a status not 200.
STATUS static enum status nas_admin_post(const struct nas_admin_session *s, str form, struct buf *body,
                                         struct buf *why) {
    struct netclient_header headers[2] = {
        {.name = STR("Content-Type"), .value = STR("application/x-www-form-urlencoded")},
        {.name = STR("X-SYNO-TOKEN"), .value = buf_str(&s->token)},
    };
    struct netclient_request req = {
        .method = STR("POST"),
        .url = buf_str(&s->url),
        .headers = headers,
        .header_count = s->token.len > 0 ? 2 : 1,
        .has_body = true,
        .body = form,
    };
    struct netclient_response *resp = nullptr;
    struct netclient_error err;
    // DSM's door (doors.h), or a test's stand-in on loopback.
    struct decl_door_test stand_in;
    bool test = decl_door_stand_in(req.url, &stand_in);
    if (nas_admin_door_dsm(test ? &stand_in : nullptr, netclient_shared(), &req, &resp, &err) != status_ok) {
        buf_put(why, netclient_error_text(&err));
        return status_failed;
    }
    enum status st = netclient_response_read_all(resp, body, &err);
    uint16_t code = netclient_response_status(resp);
    netclient_response_free(resp);
    if (st != status_ok) {
        buf_put(why, netclient_error_text(&err));
        return status_failed;
    }
    if (code != 200) {
        buf_format(why, "DSM: HTTP %u", (unsigned)code);
        return status_failed;
    }
    return status_ok;
}

STATUS enum status nas_admin_login(struct nas_admin_session *s, struct buf *why) {
    struct buf pw;
    buf_init(&pw, alloc_heap());
    enum status st = nas_admin_password(&pw, why);
    if (st == status_ok) {
        st = nas_admin_login_at(STR(NAS_ADMIN_DSM), buf_str(&pw), s, why);
    } else {
        nas_admin_session_init(s, STR(NAS_ADMIN_DSM));
    }
    buf_drop(&pw);
    return st;
}

STATUS enum status nas_admin_login_at(str url, str password, struct nas_admin_session *s, struct buf *why) {
    nas_admin_session_init(s, url);
    struct nas_admin_params v;
    nas_admin_params_init(&v);
    nas_admin_params_set(&v, STR("api"), STR("SYNO.API.Auth"));
    nas_admin_params_set(&v, STR("version"), STR("7"));
    nas_admin_params_set(&v, STR("method"), STR("login"));
    nas_admin_params_set(&v, STR("account"), STR("automation"));
    nas_admin_params_set(&v, STR("passwd"), password);
    nas_admin_params_set(&v, STR("format"), STR("sid"));
    nas_admin_params_set(&v, STR("enable_syno_token"), STR("yes"));
    nas_admin_params_set(&v, STR("session"), STR("automation"));
    struct buf form;
    buf_init(&form, alloc_heap());
    nas_admin_encode(&v, &form);
    struct buf body;
    buf_init(&body, alloc_heap());
    enum status st = nas_admin_post(s, buf_str(&form), &body, why);
    if (st == status_ok) {
        st = nas_admin_login_answer(buf_str(&body), &s->sid, &s->token, why);
    }
    if (st != status_ok) {
        buf_clear(&s->sid);
        buf_clear(&s->token);
    }
    buf_drop(&body);
    buf_drop(&form);
    nas_admin_params_drop(&v);
    return st;
}

STATUS enum status nas_admin_call(const struct nas_admin_session *s, str api, str version, str method,
                                  const struct nas_admin_params *params, struct buf *out, struct buf *why) {
    struct nas_admin_params v;
    nas_admin_params_init(&v);
    nas_admin_params_set(&v, STR("api"), api);
    nas_admin_params_set(&v, STR("version"), version);
    nas_admin_params_set(&v, STR("method"), method);
    nas_admin_params_set(&v, STR("_sid"), buf_str(&s->sid));
    for (size_t i = 0; params != nullptr && i < params->len; i++) {
        nas_admin_params_set(&v, buf_str(&params->keys[i]), buf_str(&params->values[i]));
    }
    struct buf form;
    buf_init(&form, alloc_heap());
    nas_admin_encode(&v, &form);
    struct buf body;
    buf_init(&body, alloc_heap());
    enum status st = nas_admin_post(s, buf_str(&form), &body, why);
    if (st == status_ok) {
        st = nas_admin_call_answer(buf_str(&body), out, why);
    }
    buf_drop(&body);
    buf_drop(&form);
    nas_admin_params_drop(&v);
    return st;
}

void nas_admin_logout(const struct nas_admin_session *s) {
    struct nas_admin_params p;
    nas_admin_params_init(&p);
    nas_admin_params_set(&p, STR("session"), STR("automation"));
    struct buf out;
    buf_init(&out, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    (void)nas_admin_call(s, STR("SYNO.API.Auth"), STR("7"), STR("logout"), &p, &out, &why);
    buf_drop(&why);
    buf_drop(&out);
    nas_admin_params_drop(&p);
}
