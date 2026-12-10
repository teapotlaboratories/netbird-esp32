// Status LED: one look tells whoever is on site what the device is doing.
//
//   green, steady              connected: network map and home relay
//   yellow, steady             connected, but the home relay is down (peers cannot reach it)
//   green, magenta blink       connected, the SSO login expires within CONFIG_NBL_SSO_WARN_H hours
//   green, cyan blink          connected, new firmware on trial (kept after a minute)
//   blue, slow blink           connecting to NetBird (also after a lost connection)
//   white, slow blink          starting: waiting for the network or the clock
//   magenta, fast blink        a person must confirm an SSO code (sso_url/sso_code in /status)
//   cyan, fast blink           firmware update in progress
//   red, double flash          login rejected (setup key, user blocked): see last_error
//
// Every state also has its own pattern, so a plain one-colour LED (CONFIG_EXAMPLE_STATUS_LED_PLAIN)
// tells them apart too. The WS2812 is driven by the RMT peripheral: 24 bits GRB, 10 MHz ticks.
#include "status_led.h"

#include <stdint.h>
#include <time.h>

#include "driver/gpio.h"
#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "netbird_lite.h"
#include "sdkconfig.h"

#if CONFIG_EXAMPLE_STATUS_LED

static const char *TAG = "led";

typedef struct {
    uint32_t a, b;  /* colours 0xRRGGBB: slots whose mask bit is set show a, the others b */
    uint32_t mask;  /* 20 slots of 100 ms, slot 0 = bit 0 */
} pattern_t;

#define ON_ALL 0xFFFFFu
enum { P_BOOT, P_CONNECTING, P_ONLINE, P_NO_RELAY, P_EXPIRING, P_TRIAL, P_CODE, P_UPDATE, P_FATAL, P_N };
static const pattern_t PAT[P_N] = {
    [P_BOOT] = {0xFFFFFF, 0, 0x003FFu},              /* 1 s on, 1 s off */
    [P_CONNECTING] = {0x0000FF, 0, 0x7C1Fu},         /* 0.5 s on, 0.5 s off */
    [P_ONLINE] = {0x00FF00, 0, ON_ALL},
    [P_NO_RELAY] = {0xFFB000, 0, ON_ALL & ~0x80000u}, /* plain LED: a short gap every 2 s */
    [P_EXPIRING] = {0x00FF00, 0xFF00FF, ON_ALL & ~0x3u},
    [P_TRIAL] = {0x00FF00, 0x00FFFF, ON_ALL & ~0x7u},
    [P_CODE] = {0xFF00FF, 0, 0x55555u},              /* 5 flashes a second */
    [P_UPDATE] = {0x00FFFF, 0, 0x33333u},
    [P_FATAL] = {0xFF0000, 0, 0x5u},                 /* two flashes, then dark */
};

static int pick(void)
{
    nbl_status_t st;
    nbl_get_status(&st);
    nbl_ota_status_t ota;
    nbl_ota_get_status(&ota);
    if (ota.busy) {
        return P_UPDATE;
    }
    if (st.state == NBL_SSO_WAIT || st.sso_code[0]) {
        return P_CODE;
    }
    if (st.state == NBL_FATAL) {
        return P_FATAL;
    }
    if (st.state == NBL_IDLE || st.state == NBL_WAIT_TIME) {
        return P_BOOT;
    }
    if (st.state != NBL_SYNCED) {
        return P_CONNECTING;
    }
    if (!st.relay_up) {
        return P_NO_RELAY;
    }
    if (ota.trial) {
        return P_TRIAL;
    }
#ifdef CONFIG_NBL_SSO_WARN_H
    if (st.sso_expires && st.sso_expires - (int64_t)time(NULL) < (int64_t)CONFIG_NBL_SSO_WARN_H * 3600) {
        return P_EXPIRING;
    }
#endif
    return P_ONLINE;
}

#if CONFIG_EXAMPLE_STATUS_LED_WS2812
static rmt_channel_handle_t s_ch;
static rmt_encoder_handle_t s_enc;

static esp_err_t led_init(void)
{
    rmt_tx_channel_config_t cc = {
        .gpio_num = CONFIG_EXAMPLE_STATUS_LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10000000,
        .mem_block_symbols = 48,
        .trans_queue_depth = 2,
    };
    /* WS2812: 0 = 0.3 us high, 0.9 us low; 1 = 0.9 us high, 0.3 us low; MSB first */
    rmt_bytes_encoder_config_t ec = {
        .bit0 = {.level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9},
        .bit1 = {.level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3},
        .flags.msb_first = 1,
    };
    esp_err_t e = rmt_new_tx_channel(&cc, &s_ch);
    if (e == ESP_OK) {
        e = rmt_new_bytes_encoder(&ec, &s_enc);
    }
    if (e == ESP_OK) {
        e = rmt_enable(s_ch);
    }
    return e;
}

static void led_set(uint32_t rgb)
{
    unsigned br = CONFIG_EXAMPLE_STATUS_LED_BRIGHTNESS;
    uint8_t grb[3] = {(uint8_t)(((rgb >> 8) & 0xFF) * br / 255), (uint8_t)(((rgb >> 16) & 0xFF) * br / 255),
                      (uint8_t)((rgb & 0xFF) * br / 255)};
    rmt_transmit_config_t tc = {.loop_count = 0};
    if (rmt_transmit(s_ch, s_enc, grb, sizeof(grb), &tc) == ESP_OK) {
        rmt_tx_wait_all_done(s_ch, 50); /* then at least 100 ms low: the LED latches the colour */
    }
}
#else
static esp_err_t led_init(void)
{
    gpio_config_t gc = {.pin_bit_mask = 1ULL << CONFIG_EXAMPLE_STATUS_LED_GPIO, .mode = GPIO_MODE_OUTPUT};
    return gpio_config(&gc);
}

static void led_set(uint32_t rgb)
{
    gpio_set_level(CONFIG_EXAMPLE_STATUS_LED_GPIO, rgb != 0);
}
#endif

static void led_task(void *arg)
{
    (void)arg;
    uint32_t last = UINT32_MAX;
    for (unsigned slot = 0;; slot = (slot + 1) % 20) {
        const pattern_t *p = &PAT[pick()];
        uint32_t c = (p->mask >> slot) & 1 ? p->a : p->b;
#if !CONFIG_EXAMPLE_STATUS_LED_WS2812
        c = (p->mask >> slot) & 1; /* a plain LED shows the pattern only */
#endif
        if (c != last) {
            led_set(c);
            last = c;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

void status_led_start(void)
{
    if (!GPIO_IS_VALID_OUTPUT_GPIO(CONFIG_EXAMPLE_STATUS_LED_GPIO)) {
        ESP_LOGW(TAG, "GPIO %d cannot drive the status LED", CONFIG_EXAMPLE_STATUS_LED_GPIO);
        return;
    }
    esp_err_t e = led_init();
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "Status LED on GPIO %d: %s", CONFIG_EXAMPLE_STATUS_LED_GPIO, esp_err_to_name(e));
        return;
    }
    if (xTaskCreate(led_task, "led", 2560, NULL, 2, NULL) != pdPASS) {
        ESP_LOGW(TAG, "No memory for the status LED task");
        return;
    }
    ESP_LOGI(TAG, "Status LED on GPIO %d", CONFIG_EXAMPLE_STATUS_LED_GPIO);
}

#else
void status_led_start(void)
{
}
#endif
