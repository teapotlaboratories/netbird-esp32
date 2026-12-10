// Host unit tests for the hawkBit DDI parts (nbl_hawkbit.c) and the nested JSON lookups they use
// (nbl_sso.c). The answers are those of a hawkBit 1.2.1 server, host name replaced.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nbl_hawkbit.h"
#include "nbl_sso.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

#define B "http://hawkbit.example.com:8080/DEFAULT/controller/v1/esp32-s3-router"

static const char BASE_IDLE[] =
    "{\"config\":{\"polling\":{\"sleep\":\"00:05:00\"}},\"_links\":{\"configData\":{\"href\":\"" B "/configData\"}}}";
static const char BASE_DEPLOY[] =
    "{\"config\":{\"polling\":{\"sleep\":\"00:05:00\"}},\"_links\":{\"deploymentBase\":{\"href\":\"" B
    "/deploymentBase/1?c=411599879\"},\"configData\":{\"href\":\"" B "/configData\"}}}";
static const char BASE_CANCEL[] =
    "{\"config\":{\"polling\":{\"sleep\":\"00:05:00\"}},\"_links\":{\"cancelAction\":{\"href\":\"" B "/cancelAction/1\"}}}";
static const char CANCEL[] = "{\"id\":\"1\",\"cancelAction\":{\"stopId\":\"1\"}}";
static const char DEPLOY[] =
    "{\"id\":\"1\",\"deployment\":{\"download\":\"forced\",\"update\":\"forced\",\"chunks\":[{\"part\":\"esp32-netbird\","
    "\"version\":\"0.0.1\",\"name\":\"fixture\",\"artifacts\":[{\"filename\":\"hb-fixture.bin\",\"hashes\":{\"sha1\":"
    "\"7b4f8bf50631400a904d626d198ea1ed9cd36c05\",\"md5\":\"8ff1c1af5356964997c1133d97fb80f5\",\"sha256\":"
    "\"3f36516c9dfdbc851295451b9f19ba3957e6b36f89236721506906f2135a6072\"},\"size\":1000,\"_links\":{\"download-http\":"
    "{\"href\":\"" B "/softwaremodules/1/artifacts/hb-fixture.bin\"},\"md5sum-http\":{\"href\":\"" B
    "/softwaremodules/1/artifacts/hb-fixture.bin.MD5SUM\"}}}]}]}}";

static void test_json(void)
{
    const char *js = " {\"a\":{\"b\":[1, \"x\" ,{\"c\":\"d\"}]},\"e\":[]} ";
    const char *v, *w;
    size_t vn, wn;
    CHECK(nbl_json_get(js, strlen(js), "a", &v, &vn) == 0 && vn == 25 && v[0] == '{' && v[vn - 1] == '}');
    CHECK(nbl_json_get(v, vn, "b", &v, &vn) == 0 && v[0] == '[');
    CHECK(nbl_json_at(v, vn, 0, &w, &wn) == 0 && wn == 1 && w[0] == '1');
    CHECK(nbl_json_at(v, vn, 1, &w, &wn) == 0 && wn == 3 && !memcmp(w, "\"x\"", 3));
    char o[8];
    CHECK(nbl_json_at(v, vn, 2, &w, &wn) == 0 && nbl_json_str(w, wn, "c", o, sizeof(o)) == 0 && !strcmp(o, "d"));
    CHECK(nbl_json_at(v, vn, 3, &w, &wn) == -1);
    CHECK(nbl_json_get(js, strlen(js), "e", &v, &vn) == 0 && nbl_json_at(v, vn, 0, &w, &wn) == -1);
    CHECK(nbl_json_get(js, strlen(js), "b", &v, &vn) == -1); /* only top-level members */
    CHECK(nbl_json_at("{}", 2, 0, &w, &wn) == -1);
    CHECK(nbl_json_at("[1,", 3, 1, &w, &wn) == -1);
    CHECK(nbl_json_at("[1 2]", 5, 1, &w, &wn) == -1);
    CHECK(nbl_json_at("[\"a", 3, 0, &w, &wn) == -1);
    CHECK(nbl_json_get("{\"a\":{\"b\":1", 11, "a", &v, &vn) == -1); /* cut off */
}

static void test_duration(void)
{
    CHECK(nbl_hb_duration("00:05:00") == 300);
    CHECK(nbl_hb_duration("01:00:01") == 3601);
    CHECK(nbl_hb_duration("99:59:59") == 99 * 3600 + 59 * 60 + 59);
    CHECK(nbl_hb_duration("00:60:00") == -1);
    CHECK(nbl_hb_duration("0:05:00") == -1);
    CHECK(nbl_hb_duration("00:05:00x") == -1);
    CHECK(nbl_hb_duration("00:05") == -1);
    CHECK(nbl_hb_duration("") == -1);
}

static void test_base(void)
{
    nbl_hb_base_t b;
    CHECK(nbl_hb_parse_base(BASE_IDLE, strlen(BASE_IDLE), &b) == 0);
    CHECK(b.sleep_s == 300 && !b.deploy[0] && !b.cancel[0] && b.config_data);
    CHECK(nbl_hb_parse_base(BASE_DEPLOY, strlen(BASE_DEPLOY), &b) == 0);
    CHECK(!strcmp(b.deploy, B "/deploymentBase/1?c=411599879") && !b.cancel[0] && b.config_data);
    char id[24];
    CHECK(nbl_hb_href_id(b.deploy, id, sizeof(id)) == 0 && !strcmp(id, "1"));
    CHECK(nbl_hb_parse_base(BASE_CANCEL, strlen(BASE_CANCEL), &b) == 0);
    CHECK(!b.deploy[0] && !strcmp(b.cancel, B "/cancelAction/1") && !b.config_data);
    CHECK(nbl_hb_href_id(b.cancel, id, sizeof(id)) == 0 && !strcmp(id, "1"));
    const char *j30 = "{\"config\":{\"polling\":{\"sleep\":\"00:00:30\"}}}";
    CHECK(nbl_hb_parse_base(j30, strlen(j30), &b) == 0 && b.sleep_s == 30);
    CHECK(nbl_hb_parse_base(" {}", 3, &b) == 0 && b.sleep_s == -1 && !b.deploy[0]);
    CHECK(nbl_hb_parse_base("[]", 2, &b) == -1);
    CHECK(nbl_hb_parse_base("<html>", 6, &b) == -1);
    CHECK(nbl_hb_href_id("http://h/x/deploymentBase/123", id, sizeof(id)) == 0 && !strcmp(id, "123"));
    CHECK(nbl_hb_href_id("http://h/x/deploymentBase/", id, sizeof(id)) == -1);
    CHECK(nbl_hb_href_id("123", id, sizeof(id)) == -1);
    CHECK(nbl_hb_href_id("http://h/a12345678901234567890", id, 8) == -1);
}

static void test_deploy(void)
{
    nbl_hb_deploy_t d;
    const char *why = NULL;
    CHECK(nbl_hb_parse_deploy(DEPLOY, strlen(DEPLOY), &d, &why) == 0);
    CHECK(!strcmp(d.id, "1") && d.download == NBL_HB_FORCED && d.update == NBL_HB_FORCED && !d.window_closed);
    CHECK(!strcmp(d.version, "0.0.1") && !strcmp(d.filename, "hb-fixture.bin") && d.size == 1000);
    CHECK(!strcmp(d.url, B "/softwaremodules/1/artifacts/hb-fixture.bin"));
    CHECK(d.sha256[0] == 0x3f && d.sha256[31] == 0x72);

    /* https download preferred, skip and the maintenance window read, a second non-.bin artifact ignored */
    const char *j2 =
        "{\"id\":\"7\",\"deployment\":{\"download\":\"attempt\",\"update\":\"skip\",\"maintenanceWindow\":\"unavailable\","
        "\"chunks\":[{\"version\":\"2\",\"artifacts\":[{\"filename\":\"notes.txt\",\"size\":5},{\"filename\":\"fw.bin\","
        "\"hashes\":{\"sha256\":\"" "0000000000000000000000000000000000000000000000000000000000000001" "\"},\"size\":7,"
        "\"_links\":{\"download-http\":{\"href\":\"http://h/a\"},\"download\":{\"href\":\"https://h/a\"}}}]}]}}";
    CHECK(nbl_hb_parse_deploy(j2, strlen(j2), &d, &why) == 0);
    CHECK(!strcmp(d.id, "7") && d.download == NBL_HB_ATTEMPT && d.update == NBL_HB_SKIP && d.window_closed);
    CHECK(!strcmp(d.url, "https://h/a") && d.sha256[31] == 1 && d.size == 7 && !strcmp(d.version, "2"));

    struct {
        const char *js, *why;
    } bad[] = {
        {"{\"deployment\":{\"chunks\":[]}}", "deployment without an action id"},
        {"{\"id\":\"1\"}", "deployment without chunks"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[]}}", "the deployment holds no .bin artifact"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"size\":1}]}]}}",
         "the artifact has no SHA-256"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"hashes\":{\"sha256\":\"abc\"},"
         "\"size\":1}]}]}}",
         "the artifact has no SHA-256"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"hashes\":{\"sha256\":\""
         "00000000000000000000000000000000000000000000000000000000000000000\"},\"size\":1}]}]}}",
         "the artifact has no SHA-256"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"hashes\":{\"sha256\":\""
         "0000000000000000000000000000000000000000000000000000000000000000\"},\"size\":0}]}]}}",
         "the artifact has no size"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"hashes\":{\"sha256\":\""
         "0000000000000000000000000000000000000000000000000000000000000000\"},\"size\":3}]}]}}",
         "the artifact has no download link"},
        {"{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\"}]},{\"artifacts\":[{\"filename\":"
         "\"b.bin\"}]}]}}",
         "the artifact has no SHA-256"}, /* the first one fails before the second is counted */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        why = NULL;
        CHECK(nbl_hb_parse_deploy(bad[i].js, strlen(bad[i].js), &d, &why) == -1 && why && !strcmp(why, bad[i].why));
    }
    const char *two =
        "{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"a.bin\",\"hashes\":{\"sha256\":\""
        "0000000000000000000000000000000000000000000000000000000000000000\"},\"size\":3,\"_links\":{\"download\":{\"href\":"
        "\"https://h/a\"}}}]},{\"artifacts\":[{\"filename\":\"b.bin\"}]}]}}";
    CHECK(nbl_hb_parse_deploy(two, strlen(two), &d, &why) == -1 && !strcmp(why, "the deployment holds more than one .bin artifact"));
    /* a long file name is not a .bin to install */
    char longname[300];
    snprintf(longname, sizeof(longname),
             "{\"id\":\"1\",\"deployment\":{\"chunks\":[{\"artifacts\":[{\"filename\":\"%0120d.bin\"}]}]}}", 0);
    CHECK(nbl_hb_parse_deploy(longname, strlen(longname), &d, &why) == -1 && !strcmp(why, "the deployment holds no .bin artifact"));
}

static void test_cancel(void)
{
    char s[24];
    CHECK(nbl_hb_parse_cancel(CANCEL, strlen(CANCEL), s, sizeof(s)) == 0 && !strcmp(s, "1"));
    CHECK(nbl_hb_parse_cancel("{\"id\":\"1\"}", 10, s, sizeof(s)) == -1 && !s[0]);
    CHECK(nbl_hb_parse_cancel("{\"cancelAction\":{\"stopId\":\"\"}}", 30, s, sizeof(s)) == -1);
}

static void test_out(void)
{
    char o[160];
    CHECK(nbl_hb_feedback(o, sizeof(o), "proceeding", "none", "downloading") > 0);
    CHECK(!strcmp(o, "{\"status\":{\"execution\":\"proceeding\",\"result\":{\"finished\":\"none\"},\"details\":[\"downloading\"]}}"));
    CHECK(nbl_hb_feedback(o, sizeof(o), "closed", "success", NULL) > 0);
    CHECK(!strcmp(o, "{\"status\":{\"execution\":\"closed\",\"result\":{\"finished\":\"success\"}}}"));
    int n = nbl_hb_feedback(o, sizeof(o), "closed", "failure", "bad \"sig\"\\\n");
    CHECK(n == (int)strlen(o) && strstr(o, "[\"bad \\\"sig\\\"\\\\\\u000a\"]"));
    CHECK(nbl_hb_feedback(o, 40, "closed", "failure", "a long detail that does not fit") == -1 && !o[0]);
    for (size_t cap = 0; cap < 80; cap++) { /* never past cap */
        char small[80];
        memset(small, 'x', sizeof(small));
        int r = nbl_hb_feedback(small, cap, "closed", "success", "d");
        CHECK(r == -1 || (r >= 0 && (size_t)r < cap));
        for (size_t i = cap; i < sizeof(small); i++) {
            if (small[i] != 'x') {
                CHECK(0);
                break;
            }
        }
    }
    const char *kv[] = {"version", "v0.3.0", "slot", "ota_0", "empty", NULL};
    CHECK(nbl_hb_attributes(o, sizeof(o), kv, 3) > 0);
    CHECK(!strcmp(o, "{\"mode\":\"merge\",\"data\":{\"version\":\"v0.3.0\",\"slot\":\"ota_0\",\"empty\":\"\"}}"));
    CHECK(nbl_hb_attributes(o, sizeof(o), kv, 0) > 0 && !strcmp(o, "{\"mode\":\"merge\",\"data\":{}}"));
    CHECK(nbl_hb_attributes(o, 20, kv, 3) == -1 && !o[0]);

    CHECK(nbl_hb_base_url(o, sizeof(o), "http://hawkbit.example.com:8080/", "DEFAULT", "esp32-s3-router") > 0);
    CHECK(!strcmp(o, "http://hawkbit.example.com:8080/DEFAULT/controller/v1/esp32-s3-router"));
    CHECK(nbl_hb_base_url(o, sizeof(o), "https://h", "DEFAULT", "a b") == -1 && !o[0]);
    CHECK(nbl_hb_base_url(o, sizeof(o), "https://h", "", "id") == -1);
    CHECK(nbl_hb_base_url(o, sizeof(o), "https://h", "T", "id/../x") == -1);
    CHECK(nbl_hb_base_url(o, sizeof(o), "ftp://h", "T", "id") == -1);
    CHECK(nbl_hb_base_url(o, 20, "https://hawkbit.example.com", "T", "id") == -1 && !o[0]);
}

static void test_outcome(void)
{
    CHECK(nbl_hb_outcome("1.1", "1.1", true) == NBL_HB_WAIT);
    CHECK(nbl_hb_outcome("1.1", "1.1", false) == NBL_HB_SUCCESS);
    CHECK(nbl_hb_outcome("1.1", "1.0", false) == NBL_HB_FAILURE);
    CHECK(nbl_hb_outcome("1.1", "1.0", true) == NBL_HB_FAILURE);
}

int main(void)
{
    test_json();
    test_duration();
    test_base();
    test_deploy();
    test_cancel();
    test_out();
    test_outcome();
    printf("test_hawkbit: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
