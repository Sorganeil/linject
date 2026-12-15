#ifndef MAPPER_H
#define MAPPER_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/* hooks a hot import, maps the dll without the windows loader, then puts the
   import back. returns the image base on success. */
bool inject(pid_t pid, const char *dll, uintptr_t *base_out);

#endif
