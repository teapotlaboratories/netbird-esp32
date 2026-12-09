// Host unit tests for the peer table slot choice (nbl_slots.c).
#include <stdio.h>
#include <string.h>

#include "nbl_slots.h"

static int fails, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

static void test_pick(void)
{
    nbl_slot_t s[5];
    memset(s, 0, sizeof(s));
    CHECK(nbl_slot_pick(s, 5) == 0); /* all free */
    CHECK(nbl_slot_pick(s, 0) == -1);

    for (int i = 0; i < 5; i++) {
        s[i].used = true;
        s[i].up = true;
    }
    CHECK(nbl_slot_pick(s, 5) == -1); /* everyone connected */
    s[3].used = false;
    CHECK(nbl_slot_pick(s, 5) == 3); /* a free slot wins */
    s[3].used = true;

    /* candidates of each kind */
    s[0] = (nbl_slot_t){.used = true, .heard = true, .active_ms = 10};     /* session lost */
    s[1] = (nbl_slot_t){.used = true, .active_ms = 50};                    /* never answered */
    s[2] = (nbl_slot_t){.used = true, .active_ms = 20};                    /* never answered, older */
    s[3] = (nbl_slot_t){.used = true, .idle = true, .heard = true, .active_ms = 900}; /* idle */
    s[4] = (nbl_slot_t){.used = true, .idle = true, .keep = true, .active_ms = 1};    /* kept */
    CHECK(nbl_slot_pick(s, 5) == 3); /* idle lazy peer first, kept one skipped */
    s[3].up = true;
    CHECK(nbl_slot_pick(s, 5) == 2); /* then the older of those that never answered */
    s[2].keep = true;
    CHECK(nbl_slot_pick(s, 5) == 1);
    s[1].up = true;
    CHECK(nbl_slot_pick(s, 5) == 0); /* then a peer whose session is down */
    s[0].keep = true;
    CHECK(nbl_slot_pick(s, 5) == -1);

    /* among idle peers the one inactive longest */
    nbl_slot_t t[3] = {{.used = true, .idle = true, .active_ms = 300},
                       {.used = true, .idle = true, .active_ms = 100},
                       {.used = true, .idle = true, .active_ms = 200}};
    CHECK(nbl_slot_pick(t, 3) == 1);
}

static void test_order(void)
{
    uint8_t p[7] = {NBL_SLOT_PRIO_LAZY, NBL_SLOT_PRIO_PERMANENT, NBL_SLOT_PRIO_ROUTING, NBL_SLOT_PRIO_LAZY,
                    NBL_SLOT_PRIO_ROUTING, NBL_SLOT_PRIO_PERMANENT, 9};
    int o[7];
    nbl_slot_order(p, 7, o);
    int want[7] = {2, 4, 1, 5, 0, 3, 6};
    CHECK(!memcmp(o, want, sizeof(want)));
    nbl_slot_order(p, 0, o);
}

int main(void)
{
    test_pick();
    test_order();
    printf("test_slots: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
