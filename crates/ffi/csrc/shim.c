#include "shim.h"

#include <string.h>

int feed_shim_compiler(uint8_t *out, size_t cap, size_t *written)
{
    static const char name[] = __VERSION__;
    const size_t len = sizeof(name) - 1;

    if (len > cap) {
        return 1;
    }
    memcpy(out, name, len);
    *written = len;
    return 0;
}
