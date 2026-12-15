#ifndef ERROR_H
#define ERROR_H

#include <stdbool.h>

/* formats into one shared buffer and returns false, so a bool function can
   write `return fail(...)` and still hand back a message */
bool fail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* the message from the last fail, without formatting a new one */
const char *last_error(void);

#endif
