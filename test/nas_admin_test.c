// nas_test.go's tests, carried over through the Rust, and Go's words for the JSON DSM and OpenBao
// answer with (go1.26's encoding/json). Nothing reaches the NAS or OpenBao.
#include "../src/nas_admin_internal.h"

#include <test_harness.h>

static str raw(const char *p, size_t n) {
    return (str){p, n};
}

TEST(clean_drops_the_noise) {
    str in = STR("** WARNING: connection is not using a post-quantum key exchange algorithm.\n"
                 "** This session may be vulnerable to \"store now, decrypt later\" attacks.\n"
                 "real output\r\n"
                 "We trust you have received the usual lecture from the local System\n"
                 "last line");
    struct buf out;
    buf_init(&out, alloc_heap());
    nas_admin_clean(in, &out);
    EXPECT_STR_EQ(buf_str(&out), STR("real output\nlast line\n"));
    buf_drop(&out);
}

TEST(clean_stops_at_a_line_too_long) {
    struct buf in;
    buf_init(&in, alloc_heap());
    buf_put(&in, STR("first\n"));
    for (size_t i = 0; i < ((size_t)1 << 20U); i++) {
        buf_put_byte(&in, 'x');
    }
    buf_put(&in, STR("\nafter\n"));
    struct buf out;
    buf_init(&out, alloc_heap());
    nas_admin_clean(buf_str(&in), &out);
    EXPECT_STR_EQ(buf_str(&out), STR("first\n"));
    buf_drop(&out);
    buf_drop(&in);
}

TEST(parse_params_reads_key_values) {
    str args[] = {STR("name=\"tools\""), STR("additional=[\"real_path\"]"), STR("name=later")};
    struct nas_admin_params p;
    nas_admin_params_init(&p);
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(nas_admin_parse_params(args, 3, &p, &why), status_ok);
    str v = STR("");
    EXPECT(nas_admin_params_get(&p, STR("name"), &v));
    EXPECT_STR_EQ(v, STR("later"));
    EXPECT(nas_admin_params_get(&p, STR("additional"), &v));
    EXPECT_STR_EQ(v, STR("[\"real_path\"]"));
    str bad[] = {STR("novalue")};
    EXPECT_EQ(nas_admin_parse_params(bad, 1, &p, &why), status_failed);
    EXPECT_STR_EQ(buf_str(&why), STR("\"novalue\" is not key=value"));
    buf_clear(&why);
    str empty_key[] = {STR("=v")};
    EXPECT_EQ(nas_admin_parse_params(empty_key, 1, &p, &why), status_failed);
    EXPECT_STR_EQ(buf_str(&why), STR("\"=v\" is not key=value"));
    buf_drop(&why);
    nas_admin_params_drop(&p);
}

TEST(has_host_finds_a_host_line) {
    str cfg = STR("Host nas\n  HostName nas\n\nHost nas-admin other\n  User automation\n");
    EXPECT(nas_admin_has_host(cfg, STR("nas-admin")));
    EXPECT(!nas_admin_has_host(cfg, STR("nas-ad")));
    EXPECT(nas_admin_has_host(cfg, STR("other")));
    // Go's EqualFold and Fields: any case, U+017F for s, Unicode's spaces.
    EXPECT(nas_admin_has_host(STR("HOST\xc2\xa0x\n"), STR("x")));
    EXPECT(nas_admin_has_host(STR("Ho\xc5\xbft x"), STR("x")));
    EXPECT(!nas_admin_has_host(STR("Hostx x"), STR("x")));
    EXPECT(!nas_admin_has_host(STR("Host"), STR("Host")));
}

struct bao {
    struct buf asked;
    str answer;
    bool fail;
};

STATUS static enum status bao_read(void *context, str path, struct buf *out, struct buf *why) {
    struct bao *b = context;
    buf_put(&b->asked, path);
    if (b->fail) {
        buf_put(why, STR("device_not_registered"));
        return status_failed;
    }
    buf_put(out, b->answer);
    return status_ok;
}

// The password from an answer, or the error's words.
static void password_of(str answer, bool fail, struct buf *out) {
    struct bao b = {.answer = answer, .fail = fail};
    buf_init(&b.asked, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    if (nas_admin_password_with(bao_read, &b, out, &why) != status_ok) {
        buf_put(out, STR("error: "));
        buf_put(out, buf_str(&why));
    }
    EXPECT_STR_EQ(buf_str(&b.asked), STR("secret/data/nas/automation"));
    buf_drop(&why);
    buf_drop(&b.asked);
}

#define EXPECT_PASSWORD(answer, fail, want)                                                                            \
    do {                                                                                                               \
        struct buf got_;                                                                                               \
        buf_init(&got_, alloc_heap());                                                                                 \
        password_of(STR(answer), fail, &got_);                                                                         \
        EXPECT_STR_EQ(buf_str(&got_), STR(want));                                                                      \
        buf_drop(&got_);                                                                                               \
    } while (0)

TEST(password_reads_openbao_as_go_does) {
    EXPECT_PASSWORD("{\"data\":{\"data\":{\"password\":\"fixture-pw\"}}}", false, "fixture-pw");
    EXPECT_PASSWORD("", true, "error: reading secret/nas/automation from OpenBao: device_not_registered");
    EXPECT_PASSWORD("{\"data\":{\"data\":{}}}", false, "error: OpenBao secret/nas/automation has no password");
    EXPECT_PASSWORD("{\"Data\":{\"Data\":{\"PASSWORD\":\"a\",\"password\":\"b\"}}}", false, "b");
    EXPECT_PASSWORD("{\"data\":{\"data\":{\"pa\xc5\xbfsword\":\"long-s\"}}}", false, "long-s");
    EXPECT_PASSWORD("{\"data\":null}", false, "error: OpenBao secret/nas/automation has no password");
    EXPECT_PASSWORD("{\"data\":{\"data\":{\"password\":5}}}", false,
                    "error: OpenBao's answer for secret/nas/automation: json: cannot unmarshal number into Go struct "
                    "field .Data.Data.Password of type string");
    EXPECT_PASSWORD("{\"data\":5}", false,
                    "error: OpenBao's answer for secret/nas/automation: json: cannot unmarshal number into Go struct "
                    "field .Data of type struct { Data struct { Password string } }");
    EXPECT_PASSWORD("\"x\"", false,
                    "error: OpenBao's answer for secret/nas/automation: json: cannot unmarshal string into Go value of "
                    "type struct { Data struct { Data struct { Password string } } }");
    EXPECT_PASSWORD("[1", false, "error: OpenBao's answer for secret/nas/automation: unexpected end of JSON input");
}

// DSM's login answer: the session and its token, or the error's words.
static void login_of(str body, struct buf *out) {
    struct buf sid;
    buf_init(&sid, alloc_heap());
    struct buf token;
    buf_init(&token, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    if (nas_admin_login_answer(body, &sid, &token, &why) == status_ok) {
        buf_format(out, "%.*s %.*s", (int)sid.len, sid.ptr, (int)token.len, token.ptr);
    } else {
        buf_put(out, buf_str(&why));
    }
    buf_drop(&why);
    buf_drop(&token);
    buf_drop(&sid);
}

#define EXPECT_LOGIN(body, want)                                                                                       \
    do {                                                                                                               \
        struct buf got_;                                                                                               \
        buf_init(&got_, alloc_heap());                                                                                 \
        login_of(STR(body), &got_);                                                                                    \
        EXPECT_STR_EQ(buf_str(&got_), STR(want));                                                                      \
        buf_drop(&got_);                                                                                               \
    } while (0)

TEST(dsm_answers_read_as_go_reads_them) {
    EXPECT_LOGIN("{\"success\":true,\"data\":{\"sid\":\"s\",\"synotoken\":\"t\"}}", "s t");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":400}}", "DSM login failed: 400");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":-0}}", "DSM login failed: 0");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":1.5}}",
                 "json: cannot unmarshal number 1.5 into Go struct field .Error.Code of type int");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":1e3}}",
                 "json: cannot unmarshal number 1e3 into Go struct field .Error.Code of type int");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":99999999999999999999}}",
                 "json: cannot unmarshal number 99999999999999999999 into Go struct field .Error.Code of type int");
    EXPECT_LOGIN("{\"success\":\"yes\"}", "json: cannot unmarshal string into Go struct field .Success of type bool");
    EXPECT_LOGIN("{\"success\":false,\"error\":{\"code\":\"x\"}}",
                 "json: cannot unmarshal string into Go struct field .Error.Code of type int");

    struct buf out;
    buf_init(&out, alloc_heap());
    struct buf why;
    buf_init(&why, alloc_heap());
    CHECK_EQ(nas_admin_call_answer(STR(" {\"a\": 1} \n"), &out, &why), status_ok);
    EXPECT_STR_EQ(buf_str(&out), STR("{\"a\": 1}"));
    EXPECT_EQ(nas_admin_call_answer(STR(""), &out, &why), status_failed);
    EXPECT_STR_EQ(buf_str(&why), STR("unexpected end of JSON input"));
    buf_drop(&why);
    buf_drop(&out);
}

TEST(forms_are_gos_url_values) {
    struct nas_admin_params p;
    nas_admin_params_init(&p);
    nas_admin_params_set(&p, STR("version"), STR("7"));
    nas_admin_params_set(&p, STR("api"), STR("SYNO.API.Auth"));
    nas_admin_params_set(&p, STR("passwd"), STR("a b&c=d/\xc3\xa9~"));
    nas_admin_params_set(&p, STR("_sid"), STR("x"));
    struct buf out;
    buf_init(&out, alloc_heap());
    nas_admin_encode(&p, &out);
    EXPECT_STR_EQ(buf_str(&out), STR("_sid=x&api=SYNO.API.Auth&passwd=a+b%26c%3Dd%2F%C3%A9~&version=7"));
    nas_admin_params_drop(&p);
    buf_clear(&out);
    struct nas_admin_params none;
    nas_admin_params_init(&none);
    nas_admin_encode(&none, &out);
    EXPECT_EQ(out.len, 0);
    nas_admin_params_drop(&none);
    buf_drop(&out);
}

TEST(quotes_are_gos) {
    struct buf out;
    buf_init(&out, alloc_heap());
    nas_admin_quote(raw("a\"b\\\n\t\x01\x7f\xff\xc3\xa9\xe2\x80\x8b", 14), &out);
    EXPECT_STR_EQ(buf_str(&out), STR("\"a\\\"b\\\\\\n\\t\\x01\\x7f\\xff\xc3\xa9\\u200b\""));
    buf_drop(&out);
    EXPECT_STR_EQ(nas_admin_trim_space(STR("\xc2\xa0 key line\r\n")), STR("key line"));
}

TEST(a_held_runs_stderr_says_whether_it_began) {
    struct buf said;
    buf_init(&said, alloc_heap());
    // The beats and the noise are nobody's words.
    EXPECT(nas_admin_held_said(STR("** This session may be vulnerable to \"store now, decrypt later\" attacks.\n"
                                   "ix-nas-began\nix-nas-beat\nix-nas-beat\n"),
                               &said));
    EXPECT_EQ(said.len, 0);
    // sudo refused: the script never ran, and why is kept.
    EXPECT(!nas_admin_held_said(STR("Sorry, try again.\nsudo: 1 incorrect password attempt\n"), &said));
    EXPECT_STR_EQ(buf_str(&said), STR("Sorry, try again. / sudo: 1 incorrect password attempt"));
    buf_drop(&said);
}

TEST(a_nas_that_isnt_there_is_not_held) {
    struct nas_admin_held *h = nullptr;
    struct buf why;
    buf_init(&why, alloc_heap());
    const struct nas_admin_where at = {.address = STR("127.0.0.1:1"),
                                       .user = STR("automation"),
                                       .identity = STR("no-such-key"),
                                       .known_hosts = STR("no-such-file"),
                                       .password = STR("pw")};
    EXPECT_EQ(nas_admin_hold_at(&at, &h, &why), status_failed);
    EXPECT(h == nullptr && why.len > 0);
    nas_admin_release(h);
    buf_drop(&why);
}
