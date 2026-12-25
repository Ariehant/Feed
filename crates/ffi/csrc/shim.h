#ifndef FEED_SHIM_H
#define FEED_SHIM_H

#include <stddef.h>
#include <stdint.h>

/*
 * Convention for every shim that produces bytes: write at most `cap` bytes to
 * `out`, store the count in `*written`, return 0. Return nonzero on failure, in
 * which case `out` and `*written` are ignored. Nothing keeps `out` afterwards.
 */

/* Name of the C compiler that built this shim, without a trailing NUL. */
int feed_shim_compiler(uint8_t *out, size_t cap, size_t *written);

#endif
