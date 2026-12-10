// Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
// libFuzzer target for the pure parsers: nbl_ws_next, nbl_relay_parse, nbl_grpc_rx_feed, nbl_acl_match,
// the routing peer's DNS forwarder (nbl_dns_parse_query, nbl_dns_reply) and the SSO device login's
// HTTP/1.1 response, JSON and URL handling (nbl_sso.c), hawkBit DDI answers (nbl_hawkbit.c).
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include "nbl_ws.h"
#include "nbl_relaymsg.h"
#include "nbl_grpc.h"
#include "nbl_acl.h"
#include "nbl_dns.h"
#include "nbl_hawkbit.h"
#include "nbl_sso.h"

static uint8_t wbuf[16384];
static uint8_t wmsg[16384]; /* WS reassembly buffer - MUST be separate from the input buffer */

static void dummy_cb(void *ctx, const uint8_t *m, size_t n) { (void)ctx; (void)m; (void)n; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 8192) return 0;

    /* 1. WebSocket: the input as a server byte stream. Masked frames are unmasked in place,
          hence the copy into a writable buffer. */
    {
        nbl_ws_t st; nbl_ws_init(&st, wmsg, sizeof(wmsg));
        nbl_ws_event_t ev;
        memcpy(wbuf, data, size);
        size_t off = 0, len = size;
        while (len > 0) {
            int r = nbl_ws_next(&st, wbuf + off, len, &ev);
            if (r <= 0) break;
            off += r; len -= r;
        }
    }
    /* 2. relay message parser */
    {
        nbl_relay_msg_t m;
        nbl_relay_parse(data, size, &m);
    }
    /* 3. gRPC message reassembly, chunk sizes derived from the input */
    {
        nbl_grpc_rx_t st; nbl_grpc_rx_init(&st, 4096);
        size_t off = 0;
        while (off < size) {
            size_t step = 1 + (data[off] % 7);
            if (step > size - off) step = size - off;
            if (nbl_grpc_rx_feed(&st, dummy_cb, NULL, data + off, step) < 0) break;
            off += step;
        }
        nbl_grpc_rx_free(&st);
    }
    /* 4. ACL: bytes 0-12 form one rule, bytes 13-16 the source address; protocol,
          has_port, destination port and the rule action reuse bytes 0-3 */
    if (size >= 17) {
        nbl_acl_rule_t r = {0};
        memcpy(&r.src, data + 0, 4); memcpy(&r.mask, data + 4, 4);
        r.proto = data[8]; memcpy(&r.p0, data + 9, 2); memcpy(&r.p1, data + 11, 2);
        if (r.p0 > r.p1) { uint16_t t = r.p0; r.p0 = r.p1; r.p1 = t; }
        r.action = data[2] >> 1;
        uint32_t src; memcpy(&src, data + 13, 4);
        nbl_acl_match(&r, 1, src, 0, data[3], data[2] & 1, (uint16_t)((data[0] << 8) | data[1]));
    }
    /* 5. DNS forwarder: the input as a query from a peer, answered with 0..3 addresses */
    {
        char name[NBL_DNS_NAME_CAP];
        uint16_t qt;
        size_t qe;
        static uint8_t out[512];
        if (nbl_dns_parse_query(data, size, name, sizeof(name), &qt, &qe) == 0) {
            if (qe > size || strlen(name) >= sizeof(name)) abort();
            uint32_t ip[3] = {0x01020304, 0x05060708, 0x090a0b0c};
            int n = data[size - 1] % 4;
            int l = nbl_dns_reply(out, sizeof(out), data, qe, data[0] & 15, ip, n, 60);
            if (l >= 0 && (size_t)l != qe + 16u * (unsigned)n) abort();
            (void)nbl_dns_fwd_match(name[0] ? name : "x", name);
        }
    }
    /* SSO: the input as an HTTP response (dechunked in place: copy), its body as both RFC 8628
       answers, and as a URL */
    {
        static char hb[8193];
        memcpy(hb, data, size);
        char *body;
        size_t bl;
        if (nbl_http_response(hb, size, &body, &bl) >= 0 && body + bl > hb + size) {
            abort();
        }
        nbl_sso_code_t c;
        nbl_sso_parse_code((const char *)data, size, &c);
        char tok[64], err[16];
        nbl_sso_parse_token((const char *)data, size, data[0] & 1, tok, sizeof(tok), err, sizeof(err));
        memcpy(hb, data, size);
        hb[size] = 0;
        char host[32], path[48], form[64];
        int port;
        nbl_sso_url(hb, host, sizeof(host), &port, path, sizeof(path));
        nbl_sso_form_add(form, sizeof(form), data[0] % 70, "k", hb);
        /* hawkBit: the input as each DDI answer; as feedback detail, attribute and href */
        nbl_hb_base_t b;
        nbl_hb_parse_base((const char *)data, size, &b);
        nbl_hb_deploy_t d;
        const char *why;
        nbl_hb_parse_deploy((const char *)data, size, &d, &why);
        char stop[24], fb[96], id[24], url[64];
        nbl_hb_parse_cancel((const char *)data, size, stop, sizeof(stop));
        nbl_hb_href_id(hb, id, sizeof(id));
        nbl_hb_duration(hb);
        if (nbl_hb_feedback(fb, sizeof(fb), "closed", "failure", hb) >= (int)sizeof(fb)) {
            abort();
        }
        const char *kv[] = {"k", hb};
        nbl_hb_attributes(fb, sizeof(fb), kv, 1);
        nbl_hb_base_url(url, sizeof(url), "http://h", "DEFAULT", hb);
        const char *v;
        size_t vn;
        if (nbl_json_at((const char *)data, size, data[0] % 4, &v, &vn) == 0 &&
            (v < (const char *)data || v + vn > (const char *)data + size)) {
            abort();
        }
    }
    return 0;
}
