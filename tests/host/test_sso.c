// Host unit tests for the SSO device login helpers (nbl_sso.c): URL, form encoding, HTTP/1.1
// responses, JSON members and the RFC 8628 answers.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_sso.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static void test_url(void)
{
    char h[32], p[32];
    int port;
    CHECK(nbl_sso_url("https://idp.example.com/oauth2/device/code", h, sizeof(h), &port, p, sizeof(p)) == 0);
    CHECK(!strcmp(h, "idp.example.com") && port == 443 && !strcmp(p, "/oauth2/device/code"));
    CHECK(nbl_sso_url("https://h:8443/t?x=1#frag", h, sizeof(h), &port, p, sizeof(p)) == 0);
    CHECK(!strcmp(h, "h") && port == 8443 && !strcmp(p, "/t?x=1"));
    CHECK(nbl_sso_url("https://h", h, sizeof(h), &port, p, sizeof(p)) == 0 && !strcmp(p, "/"));
    CHECK(nbl_sso_url("https://h?q", h, sizeof(h), &port, p, sizeof(p)) == 0 && !strcmp(p, "/?q"));
    CHECK(nbl_sso_url("http://h/x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https:///x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://h:0/x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://h:65536/x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://h:12a/x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://h:/x", h, sizeof(h), &port, p, sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://a-very-long-host-name-that-does-not-fit.example.com/", h, sizeof(h), &port, p,
                      sizeof(p)) < 0);
    CHECK(nbl_sso_url("https://h/0123456789012345678901234567890", h, sizeof(h), &port, p, sizeof(p)) < 0);
}

static void test_form(void)
{
    char f[64];
    int n = nbl_sso_form_add(f, sizeof(f), 0, "client_id", "netbird-cli");
    n = nbl_sso_form_add(f, sizeof(f), n, "scope", "openid profile email");
    CHECK(n > 0 && !strcmp(f, "client_id=netbird-cli&scope=openid%20profile%20email"));
    CHECK(n == (int)strlen(f));
    n = nbl_sso_form_add(f, sizeof(f), 0, "g", "urn:ietf&x=y~_.-");
    CHECK(!strcmp(f, "g=urn%3Aietf%26x%3Dy~_.-"));
    char s[12];
    n = nbl_sso_form_add(s, sizeof(s), 0, "a", "b");
    CHECK(n == 3);
    CHECK(nbl_sso_form_add(s, sizeof(s), n, "key", "value") == -1 && !strcmp(s, "a=b"));
    CHECK(nbl_sso_form_add(s, sizeof(s), 0, "k", "\xff\xff\xff\xff") == -1 && s[0] == 0);
    CHECK(nbl_sso_form_add(s, sizeof(s), 12, "k", "v") == -1);
}

static void test_json(void)
{
    const char *js = " { \"a\" : \"x\\\"y\\\\z\\/\\u0026\" , \"n\":{\"user_code\":\"no\",\"q\":[1,\"]\",{}]},"
                     "\"user_code\":\"ABCD-EFGH\",\"interval\":5,\"neg\":-1,\"b\":true,\"long\":\"0123456789\"}";
    size_t n = strlen(js);
    char o[16];
    long v;
    CHECK(nbl_json_str(js, n, "a", o, sizeof(o)) == 0 && !strcmp(o, "x\"y\\z/&"));
    CHECK(nbl_json_str(js, n, "user_code", o, sizeof(o)) == 0 && !strcmp(o, "ABCD-EFGH")); /* not the nested one */
    CHECK(nbl_json_int(js, n, "interval", &v) == 0 && v == 5);
    CHECK(nbl_json_int(js, n, "neg", &v) == -1);
    CHECK(nbl_json_str(js, n, "interval", o, sizeof(o)) == -1);
    CHECK(nbl_json_str(js, n, "b", o, sizeof(o)) == -1);
    CHECK(nbl_json_str(js, n, "missing", o, sizeof(o)) == -1 && o[0] == 0);
    CHECK(nbl_json_str(js, n, "long", o, 10) == -2 && o[0] == 0);
    CHECK(nbl_json_str(js, n, "long", o, 11) == 0 && !strcmp(o, "0123456789"));
    /* malformed: truncated, bad escape, control character, not an object */
    CHECK(nbl_json_str(js, n - 20, "long", o, sizeof(o)) == -1);
    CHECK(nbl_json_str("{\"a\":\"\\q\"}", 10, "a", o, sizeof(o)) == -1);
    CHECK(nbl_json_str("{\"a\":\"\x01\"}", 8, "a", o, sizeof(o)) == -1);
    CHECK(nbl_json_str("[\"a\"]", 5, "a", o, sizeof(o)) == -1);
    CHECK(nbl_json_str("{\"a\":\"\\u00e9\"}", 14, "a", o, sizeof(o)) == 0 && !strcmp(o, "?"));
    CHECK(nbl_json_str("{\"a\":\"\\u00\"}", 12, "a", o, sizeof(o)) == -1);
    CHECK(nbl_json_int("{\"a\":99999999999}", 17, "a", &v) == -1);
}

static void test_strict(void)
{
    char *b;
    size_t bl;
    char r1[] = "HTTP/1.1 2000 OK\r\n\r\n";
    CHECK(nbl_http_response(r1, strlen(r1), &b, &bl) == -1);
    char r2[] = "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nabc";
    CHECK(nbl_http_response(r2, strlen(r2), &b, &bl) == -1);
    char r3[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 2\r\n\r\nabc";
    CHECK(nbl_http_response(r3, strlen(r3), &b, &bl) == -1);
    char r4[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\ncontent-length:3 \r\n\r\nabc";
    CHECK(nbl_http_response(r4, strlen(r4), &b, &bl) == 200 && bl == 3); /* the same twice */
    char r5[] = "HTTP/1.1 200\r\n\r\nx";
    CHECK(nbl_http_response(r5, strlen(r5), &b, &bl) == 200); /* no reason phrase */
    long v;
    const char *j1 = "{\"interval\":5.9e3,\"expires_in\":12}";
    CHECK(nbl_json_int(j1, strlen(j1), "interval", &v) == -1);
    char o[32];
    const char *j2 = "{\"error\":\"bad\\u001b[31m\\nx\"}";
    CHECK(nbl_json_str(j2, strlen(j2), "error", o, sizeof(o)) == 0 && !strcmp(o, "bad?[31m?x"));
    nbl_sso_code_t c;
    const char *j3 = "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://a\",\"expires_in\":12}";
    CHECK(nbl_sso_parse_code(j3, strlen(j3), &c) == 0 && c.expires_s == 12);
}

static void test_http_complete(void)
{
    const char *cl = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    CHECK(nbl_http_complete(cl, strlen(cl)));
    CHECK(!nbl_http_complete(cl, strlen(cl) - 1)); /* body short */
    CHECK(!nbl_http_complete(cl, 20));             /* head incomplete */
    const char *ch = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    CHECK(nbl_http_complete(ch, strlen(ch)));
    CHECK(!nbl_http_complete(ch, strlen(ch) - 7)); /* before the last chunk */
    const char *nc = "HTTP/1.1 200 OK\r\n\r\nuntil close";
    CHECK(!nbl_http_complete(nc, strlen(nc)));
    const char *nb = "HTTP/1.1 204 No Content\r\n\r\n";
    CHECK(nbl_http_complete(nb, strlen(nb)));
    CHECK(!nbl_http_complete("garbage", 7));
}

static void test_http(void)
{
    char r1[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}trailing";
    char *b;
    size_t bl;
    CHECK(nbl_http_response(r1, strlen(r1), &b, &bl) == 200 && bl == 7 && !memcmp(b, "{\"a\":1}", 7));
    char r2[] = "HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n{\"er\r\n9\r\nror\":\"x\"}\r\n0\r\n\r\n";
    CHECK(nbl_http_response(r2, strlen(r2), &b, &bl) == 400 && bl == 13 && !memcmp(b, "{\"error\":\"x\"}", 13));
    char r3[] = "HTTP/1.0 500 X\r\n\r\nbody";
    CHECK(nbl_http_response(r3, strlen(r3), &b, &bl) == 500 && bl == 4);
    char r4[] = "HTTP/1.1 200 OK\r\nContent-Length: 70\r\n\r\nshort";
    CHECK(nbl_http_response(r4, strlen(r4), &b, &bl) == -1);
    char r5[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n";
    CHECK(nbl_http_response(r5, strlen(r5), &b, &bl) == -1);
    char r6[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab";
    CHECK(nbl_http_response(r6, strlen(r6), &b, &bl) == -1);
    char r7[] = "HTTP/2 200\r\n\r\n";
    CHECK(nbl_http_response(r7, strlen(r7), &b, &bl) == -1);
    char r8[] = "HTTP/1.1 2x0 OK\r\n\r\n";
    CHECK(nbl_http_response(r8, strlen(r8), &b, &bl) == -1);
    char r9[] = "HTTP/1.1 204 No Content\r\n\r\n";
    CHECK(nbl_http_response(r9, strlen(r9), &b, &bl) == 204 && bl == 0);
}

static void test_oauth(void)
{
    /* as the test server's embedded IdP (Dex) answers */
    const char *dc = "{\n   \"device_code\": \"cmxgnyqdayzvg7d2a33xqklgjfyq3ixcoqx3novh7ntvtjv7tei\",\n"
                     "   \"user_code\": \"XKZX-NMCH\",\n   \"verification_uri\": \"https://h/oauth2/device\",\n"
                     "   \"verification_uri_complete\": \"https://h/oauth2/device?user_code=XKZX-NMCH\",\n"
                     "   \"expires_in\": 300,\n   \"interval\": 5\n}";
    nbl_sso_code_t c;
    CHECK(nbl_sso_parse_code(dc, strlen(dc), &c) == 0);
    CHECK(!strcmp(c.user_code, "XKZX-NMCH") && !strcmp(c.uri, "https://h/oauth2/device?user_code=XKZX-NMCH"));
    CHECK(c.interval_s == 5 && c.expires_s == 300 && strlen(c.device_code) == 51);
    const char *auth0 = "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_url\":\"https://a/activate\"}";
    CHECK(nbl_sso_parse_code(auth0, strlen(auth0), &c) == 0 && !strcmp(c.uri, "https://a/activate"));
    CHECK(c.interval_s == 5 && c.expires_s == 600);
    /* RFC 8628 3.5: the provider's interval is kept (up to 600 s), not reset to 5 s */
    const char *slow_iv = "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://a\",\"interval\":120}";
    CHECK(nbl_sso_parse_code(slow_iv, strlen(slow_iv), &c) == 0 && c.interval_s == 120);
    const char *huge_iv = "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://a\",\"interval\":99999}";
    CHECK(nbl_sso_parse_code(huge_iv, strlen(huge_iv), &c) == 0 && c.interval_s == 600);
    const char *zero_iv = "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://a\",\"interval\":0}";
    CHECK(nbl_sso_parse_code(zero_iv, strlen(zero_iv), &c) == 0 && c.interval_s == 5);
    const char *nouri = "{\"device_code\":\"d\",\"user_code\":\"U\"}";
    CHECK(nbl_sso_parse_code(nouri, strlen(nouri), &c) == -1);
    const char *nocode = "{\"device_code\":\"\",\"user_code\":\"U\",\"verification_uri\":\"https://a\"}";
    CHECK(nbl_sso_parse_code(nocode, strlen(nocode), &c) == -1);

    char tok[32], err[16];
    const char *pend = "{\"error\":\"authorization_pending\"}";
    CHECK(nbl_sso_parse_token(pend, strlen(pend), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_PENDING);
    const char *slow = "{\"error\":\"slow_down\",\"error_description\":\"x\"}";
    CHECK(nbl_sso_parse_token(slow, strlen(slow), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_SLOW_DOWN);
    const char *den = "{\"error\":\"access_denied\"}";
    CHECK(nbl_sso_parse_token(den, strlen(den), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_DENIED);
    const char *exp = "{\"error\":\"expired_token\"}";
    CHECK(nbl_sso_parse_token(exp, strlen(exp), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_EXPIRED);
    const char *bad = "{\"error\":\"invalid_client\"}";
    CHECK(nbl_sso_parse_token(bad, strlen(bad), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_ERROR &&
          !strcmp(err, "invalid_client"));
    const char *ok = "{\"access_token\":\"AT.x.y\",\"token_type\":\"bearer\",\"expires_in\":86399,"
                     "\"id_token\":\"ID.x.y\",\"refresh_token\":\"r\"}";
    CHECK(nbl_sso_parse_token(ok, strlen(ok), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_TOKEN &&
          !strcmp(tok, "AT.x.y"));
    CHECK(nbl_sso_parse_token(ok, strlen(ok), true, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_TOKEN &&
          !strcmp(tok, "ID.x.y"));
    CHECK(nbl_sso_parse_token(ok, strlen(ok), false, tok, 5, err, sizeof(err)) == NBL_SSO_ERROR && tok[0] == 0 &&
          !strcmp(err, "token too long"));
    const char *none = "{\"token_type\":\"bearer\"}";
    CHECK(nbl_sso_parse_token(none, strlen(none), false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_ERROR);
    CHECK(nbl_sso_parse_token("<html>", 6, false, tok, sizeof(tok), err, sizeof(err)) == NBL_SSO_ERROR);
}

static void test_deadline(void)
{
    const int64_t now = 1800000000;
    int64_t d = 0;
    CHECK(nbl_sso_deadline(false, 5, 0, now, &d) == NBL_SESS_KEEP && d == 0);
    CHECK(nbl_sso_deadline(true, 0, 0, now, &d) == NBL_SESS_NONE);
    CHECK(nbl_sso_deadline(true, now + 86400, 0, now, &d) == NBL_SESS_SET && d == now + 86400);
    CHECK(nbl_sso_deadline(true, 0, 5, now, &d) == NBL_SESS_BAD); /* 1970 */
    CHECK(nbl_sso_deadline(true, -5, 0, now, &d) == NBL_SESS_BAD);
    CHECK(nbl_sso_deadline(true, now - 31LL * 86400, 0, now, &d) == NBL_SESS_BAD);
    CHECK(nbl_sso_deadline(true, now - 3600, 0, now, &d) == NBL_SESS_SET && d == now - 3600); /* clock ahead */
    CHECK(nbl_sso_deadline(true, now + 3651LL * 86400, 0, now, &d) == NBL_SESS_BAD);

    const int64_t dl = now + 48 * 3600, W = 24 * 3600, F = 3600;
    unsigned done = 0;
    CHECK(nbl_sso_step(now, dl, W, F, &done) == 0 && done == 0);
    CHECK(nbl_sso_step(dl - W, dl, W, F, &done) == NBL_SSO_STEP_WARN);
    CHECK(nbl_sso_step(dl - W + 60, dl, W, F, &done) == 0); /* once */
    CHECK(nbl_sso_step(dl - F, dl, W, F, &done) == NBL_SSO_STEP_FINAL);
    CHECK(nbl_sso_step(dl - 10, dl, W, F, &done) == 0);
    CHECK(nbl_sso_step(dl, dl, W, F, &done) == NBL_SSO_STEP_PAST);
    CHECK(nbl_sso_step(dl + 60, dl, W, F, &done) == 0);
    done = 0; /* first seen 30 minutes ahead: straight to the final step, no first warning after it */
    CHECK(nbl_sso_step(dl - 1800, dl, W, F, &done) == NBL_SSO_STEP_FINAL);
    CHECK(nbl_sso_step(dl - 1700, dl, W, F, &done) == 0 && (done & NBL_SSO_STEP_WARN));
    done = 0; /* leads of 0: never due, only the end */
    CHECK(nbl_sso_step(dl - 60, dl, 0, 0, &done) == 0);
    CHECK(nbl_sso_step(dl + 1, dl, 0, 0, &done) == NBL_SSO_STEP_PAST);
    done = 0; /* the first lead shorter than the final one: the final step covers it */
    CHECK(nbl_sso_step(dl - 600, dl, 300, F, &done) == NBL_SSO_STEP_FINAL);
    CHECK(nbl_sso_step(dl - 200, dl, 300, F, &done) == 0);
}

int main(void)
{
    test_url();
    test_form();
    test_json();
    test_http();
    test_http_complete();
    test_strict();
    test_oauth();
    test_deadline();
    if (fails) {
        printf("test_sso: %d of %d checks FAILED\n", fails, checks);
        return 1;
    }
    printf("test_sso: all %d checks passed\n", checks);
    return 0;
}
