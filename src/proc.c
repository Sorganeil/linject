#include "proc.h"

#include "error.h"
#include "log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static bool grow(struct maps *m, size_t *cap) {
    if (m->n < *cap)
        return true;
    size_t next = *cap ? *cap * 2 : 256;
    struct mapping *v = realloc(m->v, next * sizeof *v);
    if (!v)
        return false;
    m->v = v;
    *cap = next;
    return true;
}

bool maps_load(pid_t pid, struct maps *out) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);

    FILE *file = fopen(path, "re");
    if (!file)
        return fail("cannot read %s: %s", path, strerror(errno));

    struct maps m = {0};
    size_t cap = 0;
    char *line = nullptr;
    size_t linecap = 0;
    bool ok = true;

    while (getline(&line, &linecap, file) > 0) {
        unsigned long long start = 0, end = 0, offset = 0;
        char perms[8] = {0};
        int used = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %*s %*s %n", &start, &end, perms, &offset,
                   &used) < 4)
            continue;
        if (!grow(&m, &cap)) {
            ok = false;
            break;
        }

        char *p = line + used;
        while (*p == ' ')
            p++;
        size_t len = strlen(p);
        while (len && (p[len - 1] == '\n' || p[len - 1] == '\r'))
            p[--len] = 0;

        struct mapping *row = &m.v[m.n++];
        *row = (struct mapping){
            .start = (uintptr_t)start,
            .end = (uintptr_t)end,
            .offset = (uintptr_t)offset,
            .path = len ? strdup(p) : nullptr,
        };
        memcpy(row->perms, perms, 4);
    }

    free(line);
    fclose(file);
    if (!ok) {
        maps_free(&m);
        return fail("out of memory reading %s", path);
    }
    *out = m;
    return true;
}

void maps_free(struct maps *m) {
    for (size_t i = 0; i < m->n; i++)
        free(m->v[i].path);
    free(m->v);
    *m = (struct maps){0};
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

const struct mapping *maps_module(const struct maps *m, const char *name) {
    const struct mapping *best = nullptr;
    for (size_t i = 0; i < m->n; i++) {
        const struct mapping *row = &m->v[i];
        if (row->offset != 0 || !row->path)
            continue;
        if (strcasecmp(base_name(row->path), name) != 0)
            continue;
        if (!best || row->start < best->start)
            best = row;
    }
    return best;
}

const struct mapping *maps_at(const struct maps *m, uintptr_t addr) {
    for (size_t i = 0; i < m->n; i++) {
        const struct mapping *row = &m->v[i];
        if (addr >= row->start && addr < row->end)
            return row;
    }
    return nullptr;
}

static bool perms_ok(const struct maps *m, uintptr_t addr, size_t len, char want) {
    if (len == 0)
        return true;
    const struct mapping *row = maps_at(m, addr);
    if (!row || addr + len > row->end)
        return false;
    return want == 'w' ? row->perms[1] == 'w' : row->perms[2] == 'x';
}

bool maps_exec(const struct maps *m, uintptr_t addr, size_t len) {
    return perms_ok(m, addr, len, 'x');
}

bool maps_write(const struct maps *m, uintptr_t addr, size_t len) {
    return perms_ok(m, addr, len, 'w');
}

bool mem_open(struct mem *mem, pid_t pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);

    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return fail("cannot open %s: %s (check same-user access and "
                    "kernel.yama.ptrace_scope)",
                    path, strerror(errno));
    debug("opened %s", path);
    *mem = (struct mem){.fd = fd, .pid = pid};
    return true;
}

void mem_close(struct mem *mem) {
    if (mem->fd >= 0)
        close(mem->fd);
    mem->fd = -1;
}

bool mem_read(struct mem *mem, uintptr_t addr, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len) {
        ssize_t got = pread(mem->fd, p, len, (off_t)addr);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return fail("read at %#lx: %s", (unsigned long)addr, strerror(errno));
        }
        if (got == 0)
            return fail("short read at %#lx", (unsigned long)addr);
        p += got;
        addr += (uintptr_t)got;
        len -= (size_t)got;
    }
    return true;
}

bool mem_write(struct mem *mem, uintptr_t addr, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len) {
        ssize_t put = pwrite(mem->fd, p, len, (off_t)addr);
        if (put < 0) {
            if (errno == EINTR)
                continue;
            return fail("write at %#lx: %s", (unsigned long)addr, strerror(errno));
        }
        if (put == 0)
            return fail("short write at %#lx", (unsigned long)addr);
        p += put;
        addr += (uintptr_t)put;
        len -= (size_t)put;
    }
    return true;
}

bool mem_u16(struct mem *mem, uintptr_t addr, uint16_t *out) {
    uint8_t raw[2];
    if (!mem_read(mem, addr, raw, sizeof raw))
        return false;
    *out = (uint16_t)(raw[0] | raw[1] << 8);
    return true;
}

bool mem_u32(struct mem *mem, uintptr_t addr, uint32_t *out) {
    uint8_t raw[4];
    if (!mem_read(mem, addr, raw, sizeof raw))
        return false;
    *out = (uint32_t)raw[0] | (uint32_t)raw[1] << 8 | (uint32_t)raw[2] << 16 |
           (uint32_t)raw[3] << 24;
    return true;
}

bool mem_u64(struct mem *mem, uintptr_t addr, uint64_t *out) {
    uint8_t raw[8];
    if (!mem_read(mem, addr, raw, sizeof raw))
        return false;
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--)
        value = value << 8 | raw[i];
    *out = value;
    return true;
}

bool mem_put64(struct mem *mem, uintptr_t addr, uint64_t value) {
    uint8_t raw[8];
    for (int i = 0; i < 8; i++)
        raw[i] = (uint8_t)(value >> (8 * i));
    return mem_write(mem, addr, raw, sizeof raw);
}
