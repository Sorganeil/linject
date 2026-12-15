#ifndef PE_H
#define PE_H

#include "proc.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct image {
    uintptr_t base;
    uint32_t size;
    uint32_t optional;
    uint16_t optional_size;
    uint16_t sections;
    uint32_t align;
};

struct cave {
    uintptr_t start;
    uintptr_t end;
    bool exec;
    bool write;
};

/* an image already mapped inside the target */
bool image_open(struct mem *mem, uintptr_t base, struct image *out);
bool image_export(struct mem *mem, const struct image *img, const char *name,
                  uintptr_t *out);
bool image_import(struct mem *mem, const struct image *img, const char *name,
                  uintptr_t *slot, uintptr_t *original);
bool image_caves(struct mem *mem, const struct image *img, struct cave **out,
                 size_t *count);
bool zero_span(struct mem *mem, const struct cave *cave, size_t need, uintptr_t *out);

/* a PE file on disk */
struct section {
    uint32_t rva, vsize, raw, raw_size, flags;
};

struct dir {
    uint32_t rva, size;
    bool present;
};

struct file_image {
    const uint8_t *bytes;
    size_t len;
    uint64_t image_base;
    uint32_t size, headers, entry;
    uint32_t optional;
    uint16_t optional_size;
    struct section *sections;
    size_t nsections;
    struct dir reloc, imports, tls, exception;
};

bool file_parse(const uint8_t *bytes, size_t len, struct file_image *out);
void file_free(struct file_image *file);
bool file_build(const struct file_image *file, uint8_t **out);
bool file_relocate(const struct file_image *file, uint8_t *image, uint64_t delta);

#endif
