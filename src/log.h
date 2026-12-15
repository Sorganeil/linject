#ifndef LOG_H
#define LOG_H

#include <stdbool.h>

extern bool verbose;

void note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void debug(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
