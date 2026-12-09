// SSO login with the device authorization grant: the HTTPS requests to the identity provider.
#include "nbl_sso_esp.h"

#include <string.h>

#include "nbl_https_esp.h"

int nbl_sso_post(const char *url, const char *form, char *resp, size_t cap, char **body, size_t *blen)
{
    return nbl_https("POST", url, "Accept: application/json\r\n", "application/x-www-form-urlencoded", form,
                     strlen(form), resp, cap, body, blen);
}
