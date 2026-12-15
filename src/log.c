#include "log.h"

#include <stdarg.h>
#include <stdio.h>

bool verbose;

void note(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    fputs("linject: ", stderr);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
}

void debug(const char *fmt, ...) {
    if (!verbose)
        return;
    va_list args;
    va_start(args, fmt);
    fputs("linject: ", stderr);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
}
