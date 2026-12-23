/*
 * Host test for do_register() in ml_coord.c. Built and run by
 * check_register.py, which copies the function in. This file plays the
 * control server and stands in for the Noise channel, NVS and WireGuard.
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

typedef struct {
    struct {
        const char *auth_key;
        const char *device_name;
        void (*login_url_cb)(const char *url, void *context);
        void *login_url_context;
    } config;
    char ctrl_host[64];
    uint32_t vpn_ip;
    uint8_t wg_private_key[32], wg_public_key[32];
    uint16_t derp_home_region, derp_preferred_region;
    bool key_expired;
} tailtiny_t;
typedef struct { int unused; } ml_noise_state_t;

static char g_log[16384];
static int g_verbose;
static void test_log(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (g_verbose) fprintf(stderr, "  %s\n", line);
    strncat(g_log, line, sizeof(g_log) - strlen(g_log) - 1);
}
#define ESP_LOGE(tag, fmt, ...) do { (void)(tag); test_log("E " fmt, ##__VA_ARGS__); } while (0)
#define ESP_LOGW(tag, fmt, ...) do { (void)(tag); test_log("W " fmt, ##__VA_ARGS__); } while (0)
#define ESP_LOGI(tag, fmt, ...) do { (void)(tag); test_log("I " fmt, ##__VA_ARGS__); } while (0)
#define ESP_LOGD(tag, fmt, ...) do { (void)(tag); test_log("D " fmt, ##__VA_ARGS__); } while (0)

static const char *TAG = "ml_coord";
#define CTRL_HOST(ml) ((ml)->ctrl_host)
#define ML_CTRL_PROTOCOL_VER 131
#define ML_DERP_REGION 9
#define ML_PREFERRED_DERP(ml) ((ml)->derp_preferred_region)
static uint8_t s_node_key_challenge[32];
static bool s_has_node_key_challenge;

static void *ml_psram_malloc(size_t n) { return malloc(n); }
static int64_t esp_timer_get_time(void) { return 0; }
static const char *tailtiny_default_device_name(void) { return "esp32-test"; }
static void tailtiny_ip_to_str(uint32_t ip, char *buf) {
    snprintf(buf, 16, "%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)(ip >> 16 & 255),
             (unsigned)(ip >> 8 & 255), (unsigned)(ip & 255));
}

/* Keys: the public one is the private one with every bit flipped; the
 * challenge response is the private key itself, so the test sees which was used */
static uint8_t g_next_key = 0x40;
static void ml_generate_keypair(uint8_t *priv, uint8_t *pub) {
    memset(priv, g_next_key, 32);
    memset(pub, (uint8_t)~g_next_key, 32);
    g_next_key++;
}
static int x25519(uint8_t *out, const uint8_t *scalar, const uint8_t *base, int clamp) {
    (void)base; (void)clamp;
    memcpy(out, scalar, 32);
    return 0;
}
static int g_replaced;
static void ml_replace_node_key(tailtiny_t *ml, const uint8_t *priv, const uint8_t *pub) {
    memcpy(ml->wg_private_key, priv, 32);
    memcpy(ml->wg_public_key, pub, 32);
    g_replaced++;
}

/* HTTP/2 and the Noise channel: requests arrive here in clear */
static size_t frame_header(uint8_t *out, size_t len, int type, int flags, uint32_t stream) {
    out[0] = (uint8_t)(len >> 16); out[1] = (uint8_t)(len >> 8); out[2] = (uint8_t)len;
    out[3] = (uint8_t)type; out[4] = (uint8_t)flags;
    out[5] = 0; out[6] = 0; out[7] = 0; out[8] = (uint8_t)stream;
    return 9;
}
static int ml_h2_build_headers_frame(uint8_t *out, size_t size, const char *method, const char *path,
                                     const char *authority, const char *type, uint32_t stream, bool end) {
    (void)size; (void)method; (void)path; (void)authority; (void)type;
    return (int)frame_header(out, 0, 1, end ? 1 : 0, stream);
}
static int ml_h2_build_data_frame(uint8_t *out, size_t size, const uint8_t *data, size_t len,
                                  uint32_t stream, bool end) {
    if (len + 9 > size) return -1;
    frame_header(out, len, 0, end ? 1 : 0, stream);
    memcpy(out + 9, data, len);
    return (int)len + 9;
}
static int ml_h2_build_window_update(uint8_t *out, size_t size, uint32_t stream, uint32_t inc) {
    (void)size; (void)inc;
    frame_header(out, 4, 8, 0, stream);
    memset(out + 9, 0, 4);
    return 13;
}

static cJSON *g_request;
static const char *g_answer;    /* NULL: the read times out */
static bool g_cut;              /* leave END_STREAM off, then time out */
static bool g_answered;

static int noise_send(tailtiny_t *ml, ml_noise_state_t *noise, const uint8_t *data, size_t len) {
    (void)ml; (void)noise;
    if (len > 18 && data[3] == 1) {
        char *json = calloc(1, len);
        memcpy(json, data + 18, len - 18);
        cJSON_Delete(g_request);
        g_request = cJSON_Parse(json);
        free(json);
    }
    return 0;
}
static int noise_recv(tailtiny_t *ml, ml_noise_state_t *noise, uint8_t *out, size_t max) {
    (void)ml; (void)noise;
    if (!g_answer || g_answered) return -1;
    g_answered = true;
    size_t len = strlen(g_answer);
    if (len + 9 > max) return -1;
    frame_header(out, len, 0, g_cut ? 0 : 1, 1);
    memcpy(out + 9, g_answer, len);
    return (int)len + 9;
}

#include "register_extract.c"

static int g_failures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); g_failures++; } } while (0)

static int g_urls;
static char g_url[256];
static void on_url(const char *url, void *ctx) {
    CHECK(ctx == &g_urls);
    snprintf(g_url, sizeof(g_url), "%s", url);
    g_urls++;
}

static tailtiny_t ml;
static register_ctx_t ctx;
static ml_noise_state_t noise;

static void fresh(const char *auth_key, bool browser) {
    memset(&ml, 0, sizeof(ml));
    memset(&ctx, 0, sizeof(ctx));
    ml.config.auth_key = auth_key;
    if (browser) { ml.config.login_url_cb = on_url; ml.config.login_url_context = &g_urls; }
    memset(ml.wg_private_key, 0x11, 32);
    memset(ml.wg_public_key, 0xEE, 32);
    g_urls = g_replaced = 0;
    g_url[0] = 0;
}
static register_result_t answer(const char *json) {
    g_answer = json;
    g_answered = false;
    g_log[0] = 0;
    s_has_node_key_challenge = true;
    return do_register(&ml, &noise, &ctx);
}
static const char *sent(const char *name) {
    const char *s = cJSON_GetStringValue(cJSON_GetObjectItem(g_request, name));
    return s ? s : "";
}
static bool sent_key(const char *name, uint8_t byte) {
    char want[80] = "nodekey:";
    for (int i = 0; i < 32; i++) sprintf(want + 8 + 2 * i, "%02x", byte);
    return strcmp(sent(name), want) == 0;
}
static bool logged(const char *text) { return strstr(g_log, text) != NULL; }

#define GOOD    "{\"MachineAuthorized\":true,\"Node\":{\"Addresses\":[\"100.64.0.7/32\"],\"HomeDERP\":4}}"
#define EXPIRED "{\"NodeKeyExpired\":true,\"MachineAuthorized\":true}"
#define URL1    "https://login.tailscale.com/a/secret1"
#define URL2    "https://login.tailscale.com/a/secret2"
#define LOGIN(u) "{\"AuthURL\":\"" u "\",\"MachineAuthorized\":false}"
#define REFUSED "{\"Error\":\"invalid key: API key does not exist\"}"

static void test_auth_key(void) {
    fresh("tskey-test", false);
    CHECK(answer(GOOD) == REGISTER_COMPLETE);
    CHECK(ml.vpn_ip == 0x64400007 && ml.derp_home_region == 4);
    CHECK(sent_key("NodeKey", 0xEE) && !cJSON_HasObjectItem(g_request, "OldNodeKey"));
    CHECK(cJSON_HasObjectItem(g_request, "Auth") && g_replaced == 0);

    /* The reason must be in the log: README and AGENTS.md send people to it */
    CHECK(answer(REFUSED) == REGISTER_RETRY);
    CHECK(logged("rejected by the control server: invalid key: API key does not exist"));
    CHECK(answer(LOGIN(URL1)) == REGISTER_RETRY);
    CHECK(logged("Registration needs a login: the auth key is invalid, expired"));
    CHECK(!logged("secret1"));

    /* Unchanged: a plain registration goes on without a readable answer */
    CHECK(answer(NULL) == REGISTER_COMPLETE);
    CHECK(answer("{broken") == REGISTER_COMPLETE);
    CHECK(answer("{\"MachineAuthorized\":false}") == REGISTER_COMPLETE);
    CHECK(logged("waiting for approval: approve it at"));

    /* The auth key wins over the callback */
    fresh("tskey-test", true);
    CHECK(answer(LOGIN(URL1)) == REGISTER_RETRY && g_urls == 0);
}

static void test_browser_login(void) {
    fresh(NULL, true);
    CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL);
    CHECK(!cJSON_HasObjectItem(g_request, "Auth") && !cJSON_HasObjectItem(g_request, "Followup"));
    CHECK(g_urls == 1 && strcmp(g_url, URL1) == 0 && !logged("secret1"));

    /* The server holds the follow-up until the user is done: a timeout is
     * neither an error nor a reason for another URL */
    for (int i = 0; i < 3; i++) {
        CHECK(answer(NULL) == REGISTER_AWAITING_APPROVAL);
        CHECK(strcmp(sent("Followup"), URL1) == 0 && !logged("W ") && !logged("E "));
    }
    CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL && g_urls == 1);
    CHECK(answer(LOGIN(URL2)) == REGISTER_AWAITING_APPROVAL && g_urls == 2);

    /* A URL the server no longer takes is dropped, and a new one asked for */
    CHECK(answer("{\"Error\":\"auth path expired\"}") == REGISTER_RETRY);
    CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL && g_urls == 3);
    CHECK(!cJSON_HasObjectItem(g_request, "Followup"));

    CHECK(answer(GOOD) == REGISTER_COMPLETE && ctx.login_url[0] == 0);
    CHECK(g_replaced == 0);

    /* Seen on hardware as the login was approved: a plain-text error, then
     * the same URL is accepted */
    CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL && g_urls == 4);
    CHECK(answer("some plain error 123\n") == REGISTER_AWAITING_APPROVAL);
    CHECK(logged("answered the registration with: some plain error 123") && !logged("E "));
    CHECK(answer(GOOD) == REGISTER_COMPLETE && strcmp(sent("Followup"), URL1) == 0);

    /* A URL that is gone is refused every time: it must not be kept forever.
     * A held follow-up in between means it still works */
    CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL && g_urls == 5);
    CHECK(answer("gone") == REGISTER_AWAITING_APPROVAL);
    CHECK(answer(NULL) == REGISTER_AWAITING_APPROVAL);
    CHECK(answer("gone") == REGISTER_AWAITING_APPROVAL && ctx.login_url[0]);
    CHECK(answer("no such login: " URL1) == REGISTER_AWAITING_APPROVAL && !ctx.login_url[0]);
    CHECK(!logged("secret1"));
    CHECK(answer(LOGIN(URL2)) == REGISTER_AWAITING_APPROVAL && g_urls == 6);
    CHECK(!cJSON_HasObjectItem(g_request, "Followup") && strcmp(g_url, URL2) == 0);
    CHECK(answer(GOOD) == REGISTER_COMPLETE);

    /* Logged in, but the tailnet wants an admin's approval too */
    CHECK(answer("{\"MachineAuthorized\":false}") == REGISTER_AWAITING_APPROVAL);
    CHECK(logged("approve it at"));

    /* Never hand out a link to anywhere else, or one that doesn't fit */
    fresh("", true);
    CHECK(answer(LOGIN("https://login.tailscale.com.evil.example/a/x")) == REGISTER_RETRY && g_urls == 0);
    char big[600] = "{\"AuthURL\":\"https://login.tailscale.com/a/";
    memset(big + strlen(big), 'x', 300);
    strcat(big, "\"}");
    CHECK(answer(big) == REGISTER_RETRY && g_urls == 0);
    g_cut = true;
    CHECK(answer(GOOD) == REGISTER_RETRY);
    g_cut = false;
}

static void test_expired_key(bool browser) {
    fresh(browser ? NULL : "tskey-test", browser);
    uint8_t new_pub = (uint8_t)~g_next_key, new_priv = g_next_key;
    CHECK(answer(EXPIRED) == REGISTER_NEW_KEY);
    CHECK(sent_key("NodeKey", 0xEE) && ml.wg_public_key[0] == 0xEE && g_replaced == 0);

    if (browser) {
        CHECK(answer(LOGIN(URL1)) == REGISTER_AWAITING_APPROVAL && g_urls == 1);
        CHECK(answer(NULL) == REGISTER_AWAITING_APPROVAL);
        CHECK(strcmp(sent("Followup"), URL1) == 0);
    } else {
        /* No answer isn't a yes: the old key must stay */
        CHECK(answer(NULL) == REGISTER_RETRY);
        CHECK(answer(REFUSED) == REGISTER_RETRY);
    }
    /* Every attempt offers the same new key, and proves it with its own challenge */
    CHECK(sent_key("NodeKey", new_pub) && sent_key("OldNodeKey", 0xEE));
    char want[16];
    snprintf(want, sizeof(want), "chalresp:%02x%02x", new_priv, new_priv);
    CHECK(strncmp(sent("NodeKeyChallengeResponse"), want, strlen(want)) == 0);
    CHECK(g_replaced == 0 && ml.wg_public_key[0] == 0xEE);

    CHECK(answer(GOOD) == REGISTER_COMPLETE);
    CHECK(g_replaced == 1 && ml.wg_public_key[0] == new_pub && ml.wg_private_key[0] == new_priv);
    CHECK(!ctx.rotating && ctx.new_private_key[0] == 0);

    /* From here on the new key is just our key */
    CHECK(answer(GOOD) == REGISTER_COMPLETE && g_replaced == 1);
    CHECK(sent_key("NodeKey", new_pub) && !cJSON_HasObjectItem(g_request, "OldNodeKey"));

    /* Node.Expired in a MapResponse: straight to a new key */
    ml.key_expired = true;
    CHECK(answer(GOOD) == REGISTER_COMPLETE);
    CHECK(sent_key("OldNodeKey", new_pub) && g_replaced == 2 && !ml.key_expired);
}

int main(int argc, char **argv) {
    g_verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    test_auth_key();
    test_browser_login();
    test_expired_key(false);
    test_expired_key(true);
    cJSON_Delete(g_request);
    if (g_failures) { fprintf(stderr, "%d check(s) failed\n", g_failures); return 1; }
    printf("registration tests passed\n");
    return 0;
}
