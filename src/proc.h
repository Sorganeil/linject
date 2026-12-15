#ifndef PROC_H
#define PROC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct mapping {
    uintptr_t start;
    uintptr_t end;
    uintptr_t offset;
    char perms[5];
    char *path;
};

struct maps {
    struct mapping *v;
    size_t n;
};

struct mem {
    int fd;
    pid_t pid;
};

bool maps_load(pid_t pid, struct maps *out);
void maps_free(struct maps *m);

/* lowest mapping with offset 0 whose basename matches, or null */
const struct mapping *maps_module(const struct maps *m, const char *name);
const struct mapping *maps_at(const struct maps *m, uintptr_t addr);
bool maps_exec(const struct maps *m, uintptr_t addr, size_t len);
bool maps_write(const struct maps *m, uintptr_t addr, size_t len);

bool mem_open(struct mem *mem, pid_t pid);
void mem_close(struct mem *mem);
bool mem_read(struct mem *mem, uintptr_t addr, void *buf, size_t len);
bool mem_write(struct mem *mem, uintptr_t addr, const void *buf, size_t len);
bool mem_u16(struct mem *mem, uintptr_t addr, uint16_t *out);
bool mem_u32(struct mem *mem, uintptr_t addr, uint32_t *out);
bool mem_u64(struct mem *mem, uintptr_t addr, uint64_t *out);
bool mem_put64(struct mem *mem, uintptr_t addr, uint64_t value);

#endif
