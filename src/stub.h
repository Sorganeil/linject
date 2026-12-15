#ifndef STUB_H
#define STUB_H

#include <stddef.h>
#include <stdint.h>

/* command block the stub reads and the host fills in */
enum {
    DATA_RESULT = 0,
    DATA_STATE = 8,
    DATA_FUNCTION = 16,
    DATA_ARG0 = 24,
    DATA_ORIGINAL = 56,
    DATA_PROTECT = 64,
    DATA_SIZE = 80,
};

/* state goes 0 idle, 1 armed, 2 claimed, 3 done */
enum { STATE_IDLE = 0, STATE_ARMED = 1, STATE_CLAIMED = 2, STATE_DONE = 3 };

#define STUB_SIZE 192

/* builds the loader stub that runs one command per call and then tail-calls
   the original import. returns the byte count. */
size_t stub_build(uint8_t *out, size_t cap, uintptr_t data);

#endif
