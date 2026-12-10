// Status LED of the example (CONFIG_EXAMPLE_STATUS_LED): see status_led.c for the colours.
#pragma once

/** Starts the LED task. Does nothing without CONFIG_EXAMPLE_STATUS_LED or on an unusable GPIO. */
void status_led_start(void);
