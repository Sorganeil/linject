#include "mapper.h"

#include "error.h"
#include "log.h"
#include "pe.h"
#include "proc.h"
#include "stub.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_DLL_BYTES (64u * 1024 * 1024)
#define SCRATCH_SIZE 4096
#define MAX_NAME 512
#define MAX_THUNKS 65536
#define MAX_CALLBACKS 64
#define CALL_TIMEOUT_MS 5000
#define TOTAL_TIMEOUT_MS 30000

#define MEM_COMMIT_RESERVE 0x3000u
#define MEM_RELEASE 0x8000u
#define PAGE_READONLY 0x02u
#define PAGE_READWRITE 0x04u
#define PAGE_EXECUTE_READ 0x20u
#define PAGE_EXECUTE_READWRITE 0x40u

#define SCN_EXECUTE 0x20000000u
#define SCN_WRITE 0x80000000u

/* imports a game frame loop hits often enough to pick up a command quickly.
   all take four integer or pointer arguments at most. */
static const char *hot[] = {
    "QueryPerformanceCounter", "GetTickCount64", "PeekMessageW", "GetMessageW", "SleepEx",
    "WaitForSingleObjectEx",
};

struct hook {
    struct mem *mem;
    uintptr_t slot;
    uintptr_t original;
    uintptr_t stub;
    bool live;
};

struct caller {
    struct mem *mem;
    uintptr_t data;
    uint64_t deadline;
};

struct map_ctx {
    struct mem *mem;
    struct file_image *file;
    uint8_t *image;
    uintptr_t base;
    uintptr_t scratch;
    struct caller *caller;
    uintptr_t load_library;
    uintptr_t get_proc;
    uintptr_t virtual_protect;
    uintptr_t virtual_alloc;
    uintptr_t tls_alloc;
    uintptr_t tls_set;
};

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void wr32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(value >> (8 * i));
}

static void wr64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static uint64_t rd64(const uint8_t *p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; i--)
        value = value << 8 | p[i];
    return value;
}

static bool read_file(const char *path, uint8_t **out, size_t *len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail("%s: %s", path, strerror(errno));

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return fail("%s: %s", path, strerror(errno));
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > MAX_DLL_BYTES) {
        close(fd);
        return fail("%s: file size is out of range", path);
    }

    size_t size = (size_t)st.st_size;
    uint8_t *bytes = malloc(size);
    if (!bytes) {
        close(fd);
        return fail("out of memory");
    }

    size_t done = 0;
    while (done < size) {
        ssize_t got = read(fd, bytes + done, size - done);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            free(bytes);
            close(fd);
            return fail("%s: %s", path, strerror(errno));
        }
        if (got == 0) {
            free(bytes);
            close(fd);
            return fail("%s: short read", path);
        }
        done += (size_t)got;
    }
    close(fd);

    *out = bytes;
    *len = size;
    return true;
}

static bool call(struct caller *c, uintptr_t fn, const uint64_t args[4],
                 uint64_t *result) {
    if (!mem_put64(c->mem, c->data + DATA_RESULT, 0) ||
        !mem_put64(c->mem, c->data + DATA_FUNCTION, fn))
        return false;
    for (int i = 0; i < 4; i++)
        if (!mem_put64(c->mem, c->data + DATA_ARG0 + (uintptr_t)i * 8, args[i]))
            return false;
    if (!mem_put64(c->mem, c->data + DATA_STATE, STATE_ARMED))
        return false;

    struct timespec pause = {.tv_nsec = 1000000};
    uint64_t deadline = now_ms() + CALL_TIMEOUT_MS;
    if (deadline > c->deadline)
        deadline = c->deadline;

    for (;;) {
        uint64_t state = 0;
        if (!mem_u64(c->mem, c->data + DATA_STATE, &state))
            return false;
        if (state == STATE_DONE)
            break;
        if (state != STATE_ARMED && state != STATE_CLAIMED)
            return fail("loader stub reached state %llu", (unsigned long long)state);
        if (now_ms() >= deadline)
            return fail("timed out waiting for the game to call the hooked import");
        nanosleep(&pause, nullptr);
    }

    uint64_t value = 0;
    if (!mem_u64(c->mem, c->data + DATA_RESULT, &value) ||
        !mem_put64(c->mem, c->data + DATA_STATE, STATE_IDLE))
        return false;

    *result = value;
    return true;
}

static bool export_from(struct mem *mem, const struct maps *maps,
                        const char *const *modules, size_t count, const char *symbol,
                        uintptr_t *out) {
    for (size_t i = 0; i < count; i++) {
        const struct mapping *module = maps_module(maps, modules[i]);
        if (!module)
            continue;
        struct image img;
        if (!image_open(mem, module->start, &img))
            continue;
        if (image_export(mem, &img, symbol, out))
            return true;
        debug("%s not exported by %s", symbol, modules[i]);
    }
    return fail("%s is not exported by any loaded module", symbol);
}

static bool ends_with(const char *text, const char *suffix) {
    size_t text_len = strlen(text), suffix_len = strlen(suffix);
    return text_len >= suffix_len &&
           strcasecmp(text + text_len - suffix_len, suffix) == 0;
}

static bool system_module(const char *path) {
    static const char *const names[] = {
        "kernel32.dll", "ntdll.dll",    "kernelbase.dll", "user32.dll",
        "gdi32.dll",    "ucrtbase.dll", "msvcrt.dll",     "advapi32.dll",
    };
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (strcasecmp(base, names[i]) == 0)
            return true;
    return strstr(path, "system32") != nullptr || strstr(path, "syswow64") != nullptr;
}

static int hot_imports(struct mem *mem, uintptr_t base) {
    struct image img;
    if (!image_open(mem, base, &img))
        return -1;

    int found = 0;
    for (size_t i = 0; i < sizeof hot / sizeof *hot; i++) {
        uintptr_t slot = 0, original = 0;
        if (image_import(mem, &img, hot[i], &slot, &original))
            found++;
    }
    return found;
}

/* picks the module whose import table the game hits every frame. the main exe
   wins over a dll, then the module with more hot imports, then the larger one. */
static bool find_target(struct mem *mem, const struct maps *maps, struct image *image,
                        const char **function, uintptr_t *slot, uintptr_t *original) {
    const struct mapping *best = nullptr;
    int best_hot = 0;
    bool best_exe = false;

    for (size_t i = 0; i < maps->n; i++) {
        const struct mapping *row = &maps->v[i];
        if (row->offset != 0 || !row->path || row->perms[0] != 'r')
            continue;
        if (system_module(row->path))
            continue;

        bool exe = ends_with(row->path, ".exe");
        if (!exe && !ends_with(row->path, ".dll"))
            continue;

        int count = hot_imports(mem, row->start);
        if (count <= 0)
            continue;
        if (!best || (exe && !best_exe) || (exe == best_exe && count > best_hot) ||
            (exe == best_exe && count == best_hot &&
             row->end - row->start > best->end - best->start)) {
            best = row;
            best_hot = count;
            best_exe = exe;
        }
    }

    if (!best)
        return fail("no loaded module imports a frame loop function");

    if (!image_open(mem, best->start, image))
        return false;

    for (size_t i = 0; i < sizeof hot / sizeof *hot; i++) {
        if (!image_import(mem, image, hot[i], slot, original))
            continue;
        const struct mapping *owner = maps_at(maps, *original);
        if (!owner || owner->perms[2] != 'x')
            return fail("%s points outside executable memory", hot[i]);
        *function = hot[i];
        debug("hooking %s in %s at %#lx", hot[i], best->path, (unsigned long)*slot);
        return true;
    }
    return fail("no usable import in %s", best->path);
}

static bool append(struct cave **all, size_t *count, const struct cave *more, size_t n) {
    if (n == 0)
        return true;
    struct cave *grown = realloc(*all, (*count + n) * sizeof **all);
    if (!grown)
        return fail("out of memory");
    memcpy(grown + *count, more, n * sizeof *more);
    *all = grown;
    *count += n;
    return true;
}

static bool place(struct mem *mem, const struct maps *maps, const struct image *target,
                  uintptr_t *stub, uintptr_t *data) {
    struct cave *caves = nullptr;
    size_t count = 0;

    const char *names[] = {"kernel32.dll", "ntdll.dll"};

    for (size_t i = 0; i < 3; i++) {
        struct image img;
        if (i < 2) {
            const struct mapping *module = maps_module(maps, names[i]);
            if (!module || !image_open(mem, module->start, &img))
                continue;
        } else {
            img = *target;
        }

        struct cave *found = nullptr;
        size_t n = 0;
        if (!image_caves(mem, &img, &found, &n))
            continue;
        if (!append(&caves, &count, found, n)) {
            free(found);
            free(caves);
            return false;
        }
        free(found);
    }

    bool ok = false;
    uintptr_t code = 0;
    for (size_t i = 0; i < count && !code; i++)
        if (caves[i].exec)
            zero_span(mem, &caves[i], STUB_SIZE, &code);
    if (!code) {
        fail("no unused executable padding for the loader stub");
        goto done;
    }

    uintptr_t block = 0;
    for (size_t i = 0; i < count && !block; i++) {
        if (!caves[i].write)
            continue;
        uintptr_t candidate = 0;
        if (!zero_span(mem, &caves[i], DATA_SIZE, &candidate))
            continue;
        bool overlaps = candidate < code + STUB_SIZE && code < candidate + DATA_SIZE;
        if (!overlaps)
            block = candidate;
    }
    if (!block) {
        fail("no unused writable padding for the command block");
        goto done;
    }

    if (!maps_exec(maps, code, STUB_SIZE)) {
        fail("stub padding is not executable");
        goto done;
    }
    if (!maps_write(maps, block, DATA_SIZE)) {
        fail("command block padding is not writable");
        goto done;
    }

    *stub = code;
    *data = block;
    ok = true;

done:
    free(caves);
    return ok;
}

static bool cstr(const uint8_t *image, size_t size, uint32_t rva, char *out, size_t cap) {
    if (rva >= size)
        return fail("string rva %#x outside the image", rva);
    size_t room = size - rva;
    if (room > cap - 1)
        room = cap - 1;
    const uint8_t *end = memchr(image + rva, 0, room);
    if (!end)
        return fail("unterminated string at rva %#x", rva);
    size_t len = (size_t)(end - (image + rva));
    memcpy(out, image + rva, len);
    out[len] = 0;
    return true;
}

static bool put_string(struct map_ctx *c, const char *text) {
    size_t len = strlen(text) + 1;
    if (len > SCRATCH_SIZE)
        return fail("string too long for the scratch buffer");
    return mem_write(c->mem, c->scratch, text, len);
}

static bool resolve_imports(struct map_ctx *c) {
    if (!c->file->imports.present)
        return true;

    uint32_t rva = c->file->imports.rva;
    uint64_t end = (uint64_t)rva + c->file->imports.size;
    if (end > c->file->size)
        return fail("import directory outside the image");

    struct {
        char name[256];
        uint64_t handle;
    } cache[32];

    size_t cached = 0;

    for (uint32_t at = rva; (uint64_t)at + 20 <= end; at += 20) {
        uint32_t first = rd32(c->image + at + 16);
        uint32_t names = rd32(c->image + at + 12);
        uint32_t lookup = rd32(c->image + at);
        if (first == 0 && names == 0)
            break;
        if (lookup == 0)
            lookup = first;

        char dll[256];
        if (!cstr(c->image, c->file->size, names, dll, sizeof dll))
            return false;

        uint64_t handle = 0;
        for (size_t i = 0; i < cached; i++)
            if (strcasecmp(cache[i].name, dll) == 0)
                handle = cache[i].handle;
        if (!handle) {
            uint64_t args[4] = {c->scratch, 0, 0, 0};
            if (!put_string(c, dll) || !call(c->caller, c->load_library, args, &handle))
                return false;
            if (!handle)
                return fail("LoadLibraryA failed for %s", dll);
            if (cached < sizeof cache / sizeof *cache) {
                snprintf(cache[cached].name, sizeof cache[cached].name, "%s", dll);
                cache[cached++].handle = handle;
            }
        }

        for (size_t j = 0;; j++) {
            if (j >= MAX_THUNKS)
                return fail("import thunk table is too long");
            uint64_t thunk_at = (uint64_t)lookup + j * 8;
            uint64_t thunk = 0;
            if (thunk_at + 8 > c->file->size)
                return fail("import thunk outside the image");
            thunk = rd64(c->image + thunk_at);
            if (thunk == 0)
                break;

            uint64_t args[4] = {handle, 0, 0, 0};
            char symbol[MAX_NAME];
            if (thunk >> 63) {
                args[1] = thunk & 0xffff;
            } else {
                if (!cstr(c->image, c->file->size, (uint32_t)thunk + 2, symbol,
                          sizeof symbol))
                    return false;
                if (!put_string(c, symbol))
                    return false;
                args[1] = c->scratch;
            }

            uint64_t address = 0;
            if (!call(c->caller, c->get_proc, args, &address))
                return false;
            if (!address)
                return fail("GetProcAddress failed in %s", dll);
            if ((uint64_t)first + j * 8 + 8 > c->file->size)
                return fail("import slot outside the image");
            wr64(c->image + first + j * 8, address);
        }
    }
    return true;
}

struct tls {
    uint64_t callbacks[MAX_CALLBACKS];
    size_t count;
};

static bool apply_tls(struct map_ctx *c, struct tls *out) {
    if (!c->file->tls.present)
        return true;

    uint32_t rva = c->file->tls.rva;
    if ((uint64_t)rva + 40 > c->file->size)
        return fail("TLS directory outside the image");

    uint64_t start = rd64(c->image + rva) - c->base;
    uint64_t end = rd64(c->image + rva + 8) - c->base;
    uint64_t index = rd64(c->image + rva + 16) - c->base;
    uint64_t callbacks = rd64(c->image + rva + 24);
    uint32_t zero = rd32(c->image + rva + 32);

    if (end < start || end > c->file->size || index + 4 > c->file->size)
        return fail("TLS directory points outside the image");

    uint64_t args[4] = {0, 0, 0, 0};
    uint64_t slot = 0;
    if (!call(c->caller, c->tls_alloc, args, &slot))
        return false;
    if ((uint32_t)slot == 0xffffffffu)
        return fail("TlsAlloc failed");
    wr32(c->image + index, (uint32_t)slot);

    size_t template_len = (size_t)(end - start);
    size_t total = template_len + zero;
    if (total) {
        uint64_t block = 0;
        uint64_t alloc_args[4] = {0, total, MEM_COMMIT_RESERVE, PAGE_READWRITE};
        if (!call(c->caller, c->virtual_alloc, alloc_args, &block))
            return false;
        if (!block)
            return fail("VirtualAlloc failed for the TLS block");
        if (template_len && !mem_write(c->mem, block, c->image + start, template_len))
            return false;

        uint64_t set_args[4] = {slot, block, 0, 0};
        uint64_t set = 0;
        if (!call(c->caller, c->tls_set, set_args, &set))
            return false;
        if (!set)
            return fail("TlsSetValue failed");
    }

    if (callbacks) {
        uint64_t cursor = callbacks - c->base;
        while (cursor + 8 <= c->file->size && out->count < MAX_CALLBACKS) {
            uint64_t fn = rd64(c->image + cursor);
            if (fn == 0)
                break;
            out->callbacks[out->count++] = fn;
            cursor += 8;
        }
    }
    return true;
}

static bool protect(struct map_ctx *c) {
    uint64_t args[4] = {c->base, c->file->headers, PAGE_READONLY,
                        c->caller->data + DATA_PROTECT};
    uint64_t changed = 0;
    if (!call(c->caller, c->virtual_protect, args, &changed) || changed == 0)
        return fail("VirtualProtect failed for the headers");

    for (size_t i = 0; i < c->file->nsections; i++) {
        const struct section *s = &c->file->sections[i];
        if (s->vsize == 0)
            continue;
        uint32_t protection = s->flags & SCN_EXECUTE ? PAGE_EXECUTE_READ
                              : s->flags & SCN_WRITE ? PAGE_READWRITE
                                                     : PAGE_READONLY;
        uint64_t protect_args[4] = {c->base + s->rva, s->vsize, protection,
                                    c->caller->data + DATA_PROTECT};
        uint64_t done = 0;
        if (!call(c->caller, c->virtual_protect, protect_args, &done) || done == 0)
            return fail("VirtualProtect failed for section at rva %#x", s->rva);
    }
    return true;
}

static bool hook_restore(struct hook *h) {
    if (!h->live)
        return true;
    h->live = false;
    uint64_t current = 0;
    if (!mem_u64(h->mem, h->slot, &current) || current != h->stub)
        return true;
    return mem_put64(h->mem, h->slot, h->original);
}

static bool release(struct caller *c, uintptr_t virtual_free, uintptr_t addr) {
    uint64_t ignored = 0;
    uint64_t args[4] = {addr, 0, MEM_RELEASE, 0};
    return call(c, virtual_free, args, &ignored);
}

bool inject(pid_t pid, const char *dll, uintptr_t *base_out) {
    bool ok = false;
    uint8_t *raw = nullptr, *image = nullptr;
    size_t raw_len = 0;
    struct maps maps = {0};
    struct mem mem = {.fd = -1};
    struct file_image file = {0};
    struct hook hook = {0};
    struct caller caller = {0};
    struct tls tls = {0};
    uintptr_t base = 0, scratch = 0;
    uintptr_t virtual_alloc = 0, virtual_free = 0, virtual_protect = 0;
    uintptr_t load_library = 0, get_proc = 0, tls_alloc = 0, tls_set = 0;
    uintptr_t add_table = 0;

    if (!read_file(dll, &raw, &raw_len))
        return false;
    if (!file_parse(raw, raw_len, &file))
        goto done;
    if (!maps_load(pid, &maps))
        goto done;
    if (!mem_open(&mem, pid))
        goto done;

    struct image target;
    const char *function = nullptr;
    uintptr_t slot = 0, original = 0;
    if (!find_target(&mem, &maps, &target, &function, &slot, &original))
        goto done;

    uintptr_t stub = 0, data = 0;
    if (!place(&mem, &maps, &target, &stub, &data))
        goto done;
    debug("stub %#lx, block %#lx", (unsigned long)stub, (unsigned long)data);

    static const char *const kernel32[] = {"kernel32.dll"};
    static const char *const both[] = {"kernel32.dll", "ntdll.dll"};
    if (!export_from(&mem, &maps, kernel32, 1, "VirtualAlloc", &virtual_alloc) ||
        !export_from(&mem, &maps, kernel32, 1, "VirtualFree", &virtual_free) ||
        !export_from(&mem, &maps, kernel32, 1, "VirtualProtect", &virtual_protect) ||
        !export_from(&mem, &maps, kernel32, 1, "LoadLibraryA", &load_library) ||
        !export_from(&mem, &maps, kernel32, 1, "GetProcAddress", &get_proc) ||
        !export_from(&mem, &maps, kernel32, 1, "TlsAlloc", &tls_alloc) ||
        !export_from(&mem, &maps, kernel32, 1, "TlsSetValue", &tls_set) ||
        !export_from(&mem, &maps, both, 2, "RtlAddFunctionTable", &add_table))
        goto done;

    /* publish the original target once, then the stub, then hook the slot */
    uint8_t block[DATA_SIZE] = {0};
    wr64(block + DATA_ORIGINAL, original);
    uint8_t code[STUB_SIZE];
    size_t code_len = stub_build(code, sizeof code, data);
    if (code_len == 0) {
        fail("loader stub does not fit its budget");
        goto done;
    }
    if (!mem_write(&mem, data, block, sizeof block) ||
        !mem_write(&mem, stub, code, code_len))
        goto done;

    hook = (struct hook){.mem = &mem, .slot = slot, .original = original, .stub = stub};
    if (!mem_put64(&mem, slot, stub))
        goto done;
    hook.live = true;

    caller = (struct caller){
        .mem = &mem, .data = data, .deadline = now_ms() + TOTAL_TIMEOUT_MS};

    uint64_t allocated = 0;
    uint64_t alloc_args[4] = {0, file.size, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE};
    if (!call(&caller, virtual_alloc, alloc_args, &allocated))
        goto done;
    if (!allocated) {
        fail("VirtualAlloc failed for the image");
        goto done;
    }
    base = (uintptr_t)allocated;

    uint64_t scratch_at = 0;
    uint64_t scratch_args[4] = {0, SCRATCH_SIZE, MEM_COMMIT_RESERVE, PAGE_READWRITE};
    if (!call(&caller, virtual_alloc, scratch_args, &scratch_at))
        goto done;
    if (!scratch_at) {
        fail("VirtualAlloc failed for the scratch buffer");
        goto done;
    }
    scratch = (uintptr_t)scratch_at;

    if (!file_build(&file, &image))
        goto done;
    if (!file_relocate(&file, image, base - file.image_base))
        goto done;

    struct map_ctx ctx = {
        .mem = &mem,
        .file = &file,
        .image = image,
        .base = base,
        .scratch = scratch,
        .caller = &caller,
        .load_library = load_library,
        .get_proc = get_proc,
        .virtual_protect = virtual_protect,
        .virtual_alloc = virtual_alloc,
        .tls_alloc = tls_alloc,
        .tls_set = tls_set,
    };

    if (!resolve_imports(&ctx) || !apply_tls(&ctx, &tls))
        goto done;
    if (!mem_write(&mem, base, image, file.size))
        goto done;
    if (!protect(&ctx))
        goto done;

    for (size_t i = 0; i < tls.count; i++) {
        uint64_t ignored = 0;
        uint64_t args[4] = {base, 1, 0, 0};
        if (!call(&caller, (uintptr_t)tls.callbacks[i], args, &ignored))
            goto done;
    }

    if (file.exception.present) {
        uint64_t count = file.exception.size / 12;
        if (count) {
            uint64_t ignored = 0;
            uint64_t args[4] = {base + file.exception.rva, count, base, 0};
            if (!call(&caller, add_table, args, &ignored))
                note("unwind registration skipped: %s", last_error());
        }
    }

    uint64_t entry = 0;
    uint64_t entry_args[4] = {base, 1, 0, 0};
    if (!call(&caller, base + file.entry, entry_args, &entry))
        goto done;
    if ((uint32_t)entry == 0) {
        fail("DllMain returned FALSE");
        goto done;
    }

    *base_out = base;
    ok = true;

done:
    char saved[512] = {0};
    if (!ok)
        snprintf(saved, sizeof saved, "%s", last_error());
    if (!ok) {
        /* the stub has to stay hooked while VirtualFree runs through it */
        caller.deadline = now_ms() + CALL_TIMEOUT_MS;
        if (scratch)
            (void)release(&caller, virtual_free, scratch);
        if (base)
            (void)release(&caller, virtual_free, base);
    }
    if (!hook_restore(&hook))
        note("could not restore the import slot");
    if (!ok)
        fail("%s", saved);
    free(image);
    file_free(&file);
    free(raw);
    mem_close(&mem);
    maps_free(&maps);
    return ok;
}
