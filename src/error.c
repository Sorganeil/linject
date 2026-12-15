#include "error.h"

#include <stdarg.h>
#include <stdio.h>

static char message[512];

bool fail(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(message, sizeof message, fmt, args);
    va_end(args);
    return false;
}

const char *last_error(void) {
    return message;
}
