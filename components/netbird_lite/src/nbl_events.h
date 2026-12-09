// Events (nbl_set_event_cb(), nbl_get_events()): posted from any task.
#pragma once

#include "netbird_lite.h"

/** meta: printf format for the "key=value ..." text, or NULL. Thread-safe; calls the callback. */
void nbl_event_post(nbl_event_id_t id, const char *user_message, const char *meta_fmt, ...)
    __attribute__((format(printf, 3, 4)));
