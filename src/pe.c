#include "pe.h"

#include "error.h"

#include <stdlib.h>
#include <string.h>

#define MAX_SECTIONS 96
#define MAX_DESCRIPTORS 512
#define MAX_THUNKS 65536

static bool range_ok(uint64_t offset, size_t len, uint64_t limit) {
    return offset <= limit && len <= limit - offset;
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(p[0] | p[1] << 8);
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

static void wr32(uint8_t *p, uint32_t value) {
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(value >> (8 * i));
}

static void wr64(uint8_t *p, uint64_t value) {
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(value >> (8 * i));
}

static bool at(const struct image *img, uint64_t rva, size_t len, uintptr_t *out) {
    if (!range_ok(rva, len, img->size))
        return fail("rva %#lx outside the image", (unsigned long)rva);
    *out = img->base + rva;
    return true;
}

bool image_open(struct mem *mem, uintptr_t base, struct image *out) {
    uint16_t dos = 0, machine = 0, sections = 0, optional_size = 0, magic = 0;
    uint32_t pe = 0, size = 0, align = 0;

    if (!mem_u16(mem, base, &dos) || dos != 0x5a4d)
        return fail("no DOS header at %#lx", (unsigned long)base);
    if (!mem_u32(mem, base + 0x3c, &pe) || pe < 64 || pe > 4096)
        return fail("bad PE offset at %#lx", (unsigned long)base);

    uintptr_t nt = base + pe;
    uint32_t signature = 0;
    if (!mem_u32(mem, nt, &signature) || signature != 0x4550)
        return fail("no PE signature at %#lx", (unsigned long)base);
    if (!mem_u16(mem, nt + 4, &machine) || machine != 0x8664)
        return fail("not an amd64 image at %#lx", (unsigned long)base);
    if (!mem_u16(mem, nt + 6, &sections) || sections < 1 || sections > MAX_SECTIONS)
        return fail("bad section count at %#lx", (unsigned long)base);
    if (!mem_u16(mem, nt + 20, &optional_size) || optional_size < 128 ||
        optional_size > 4096)
        return fail("bad optional header size at %#lx", (unsigned long)base);

    uintptr_t optional = nt + 24;
    if (!mem_u16(mem, optional, &magic) || magic != 0x20b)
        return fail("not a PE32+ image at %#lx", (unsigned long)base);
    if (!mem_u32(mem, optional + 56, &size) || size < 4096 || size > 0x80000000u)
        return fail("bad image size at %#lx", (unsigned long)base);
    if (!mem_u32(mem, optional + 32, &align) || align == 0 || (align & (align - 1)) ||
        align > 65536)
        return fail("bad section alignment at %#lx", (unsigned long)base);

    *out = (struct image){
        .base = base,
        .size = size,
        .optional = (uint32_t)(optional - base),
        .optional_size = optional_size,
        .sections = sections,
        .align = align,
    };
    return true;
}

static bool directory(struct mem *mem, const struct image *img, uint32_t index,
                      struct dir *out) {
    uint32_t count = 0;
    if (!mem_u32(mem, img->base + img->optional + 108, &count))
        return false;
    if (index >= count || 112 + (uint64_t)(index + 1) * 8 > img->optional_size)
        return fail("image has no data directory %u", index);

    uintptr_t entry = img->base + img->optional + 112 + (uint64_t)index * 8;
    if (!mem_u32(mem, entry, &out->rva) || !mem_u32(mem, entry + 4, &out->size))
        return false;
    if (out->rva == 0 || out->size == 0)
        return fail("data directory %u is empty", index);
    if (!range_ok(out->rva, out->size, img->size))
        return fail("data directory %u is outside the image", index);
    return true;
}

static bool name_at(struct mem *mem, const struct image *img, uint32_t rva,
                    const char *name) {
    size_t len = strlen(name) + 1;
    uintptr_t addr = 0;
    if (!at(img, rva, len, &addr))
        return false;
    char buf[256];
    if (len > sizeof buf)
        return false;
    if (!mem_read(mem, addr, buf, len))
        return false;
    return buf[len - 1] == 0 && memcmp(buf, name, len - 1) == 0;
}

bool image_export(struct mem *mem, const struct image *img, const char *name,
                  uintptr_t *out) {
    struct dir dir;
    if (!directory(mem, img, 0, &dir))
        return false;

    uintptr_t table = 0;
    if (!at(img, dir.rva, 40, &table))
        return false;

    uint32_t functions = 0, names = 0, functions_rva = 0, names_rva = 0, ordinals_rva = 0;
    if (!mem_u32(mem, table + 20, &functions) || !mem_u32(mem, table + 24, &names) ||
        !mem_u32(mem, table + 28, &functions_rva) ||
        !mem_u32(mem, table + 32, &names_rva) || !mem_u32(mem, table + 36, &ordinals_rva))
        return false;
    if (functions == 0 || functions > MAX_THUNKS || names == 0 || names > MAX_THUNKS)
        return fail("bad export table in image at %#lx", (unsigned long)img->base);

    uintptr_t name_table = 0, ordinal_table = 0, function_table = 0;
    if (!at(img, names_rva, (size_t)names * 4, &name_table) ||
        !at(img, ordinals_rva, (size_t)names * 2, &ordinal_table) ||
        !at(img, functions_rva, (size_t)functions * 4, &function_table))
        return false;

    for (uint32_t i = 0; i < names; i++) {
        uint32_t rva = 0;
        if (!mem_u32(mem, name_table + i * 4, &rva) || !name_at(mem, img, rva, name))
            continue;

        uint16_t ordinal = 0;
        if (!mem_u16(mem, ordinal_table + i * 2, &ordinal) || ordinal >= functions)
            return fail("bad export ordinal for %s", name);
        uint32_t function = 0;
        if (!mem_u32(mem, function_table + (uintptr_t)ordinal * 4, &function))
            return false;
        if (function == 0)
            return fail("empty export rva for %s", name);
        if (function >= dir.rva && function < dir.rva + dir.size)
            return fail("%s is a forwarded export", name);
        return at(img, function, 1, out);
    }
    return fail("export %s not found in image at %#lx", name, (unsigned long)img->base);
}

bool image_import(struct mem *mem, const struct image *img, const char *name,
                  uintptr_t *slot, uintptr_t *original) {
    struct dir dir;
    if (!directory(mem, img, 1, &dir))
        return false;

    uintptr_t descriptors = 0;
    if (!at(img, dir.rva, dir.size, &descriptors))
        return false;

    size_t count = dir.size / 20;
    if (count > MAX_DESCRIPTORS)
        count = MAX_DESCRIPTORS;

    for (size_t i = 0; i < count; i++) {
        uintptr_t desc = descriptors + i * 20;
        uint32_t lookup = 0, first = 0;
        if (!mem_u32(mem, desc, &lookup) || !mem_u32(mem, desc + 16, &first))
            return false;
        if (first == 0)
            break;
        if (lookup == 0)
            lookup = first;

        for (size_t j = 0; j < 4096; j++) {
            uint64_t thunk = 0;
            if (!mem_u64(mem, img->base + lookup + j * 8, &thunk))
                return false;
            if (thunk == 0)
                break;
            if (thunk >> 63)
                continue;
            if (!name_at(mem, img, (uint32_t)(thunk + 2), name))
                continue;

            uintptr_t where = 0;
            if (!at(img, (uint64_t)first + j * 8, 8, &where))
                return false;
            if (where % 8)
                return fail("misaligned import slot for %s", name);
            if (!mem_u64(mem, where, original))
                return false;
            if (*original == 0)
                return fail("unbound import slot for %s", name);
            *slot = where;
            return true;
        }
    }
    return fail("import %s not found in image at %#lx", name, (unsigned long)img->base);
}

static int by_rva(const void *a, const void *b) {
    const struct section *left = a, *right = b;
    return left->rva < right->rva ? -1 : left->rva > right->rva;
}

bool image_caves(struct mem *mem, const struct image *img, struct cave **out,
                 size_t *count) {
    uintptr_t table = img->base + img->optional + img->optional_size;
    struct section *sections = calloc(img->sections, sizeof *sections);
    if (!sections)
        return fail("out of memory");

    for (uint16_t i = 0; i < img->sections; i++) {
        uintptr_t row = table + (uintptr_t)i * 40;
        if (!mem_u32(mem, row + 8, &sections[i].vsize) ||
            !mem_u32(mem, row + 12, &sections[i].rva) ||
            !mem_u32(mem, row + 16, &sections[i].raw_size) ||
            !mem_u32(mem, row + 36, &sections[i].flags)) {
            free(sections);
            return false;
        }
    }
    qsort(sections, img->sections, sizeof *sections, by_rva);

    struct cave *caves = calloc(img->sections, sizeof *caves);
    if (!caves) {
        free(sections);
        return fail("out of memory");
    }

    size_t n = 0;
    for (size_t i = 0; i < img->sections; i++) {
        const struct section *s = &sections[i];
        if (s->vsize == 0)
            continue;

        uint64_t start = (uint64_t)s->rva + s->vsize;
        uint64_t aligned =
            (uint64_t)s->rva + (s->vsize + img->align - 1) / img->align * img->align;
        uint64_t end = aligned;
        if (i + 1 < img->sections && sections[i + 1].rva < end)
            end = sections[i + 1].rva;
        if (end > img->size)
            end = img->size;
        if (end <= start)
            continue;

        caves[n++] = (struct cave){
            .start = img->base + start,
            .end = img->base + end,
            .exec = (s->flags & 0x20000000u) != 0,
            .write = (s->flags & 0x80000000u) != 0,
        };
    }

    free(sections);
    *out = caves;
    *count = n;
    return true;
}

bool zero_span(struct mem *mem, const struct cave *cave, size_t need, uintptr_t *out) {
    uintptr_t start = (cave->start + 15) & ~(uintptr_t)15;
    if (cave->end <= start)
        return false;

    size_t len = (size_t)(cave->end - start);
    if (len < need || len > 65536)
        return false;

    uint8_t *buf = malloc(len);
    if (!buf)
        return fail("out of memory");
    if (!mem_read(mem, start, buf, len)) {
        free(buf);
        return false;
    }

    bool found = false;
    for (size_t offset = 0; offset + need <= len; offset += 16) {
        if (memchr(buf + offset, 0, need) == nullptr)
            continue;
        bool zero = true;
        for (size_t k = 0; k < need; k++) {
            if (buf[offset + k] != 0) {
                zero = false;
                break;
            }
        }
        if (zero) {
            *out = start + offset;
            found = true;
            break;
        }
    }

    free(buf);
    return found;
}

static bool file_dir(const struct file_image *file, uint32_t index, struct dir *out) {
    uint32_t count = rd32(file->bytes + file->optional + 108);
    if (index >= count || 112 + (uint64_t)(index + 1) * 8 > file->optional_size)
        return true;

    const uint8_t *entry = file->bytes + file->optional + 112 + (size_t)index * 8;
    out->rva = rd32(entry);
    out->size = rd32(entry + 4);
    out->present =
        out->rva != 0 && out->size != 0 && range_ok(out->rva, out->size, file->size);
    return true;
}

bool file_parse(const uint8_t *bytes, size_t len, struct file_image *out) {
    if (len < 64 || bytes[0] != 'M' || bytes[1] != 'Z')
        return fail("file has no DOS header");

    uint32_t pe = rd32(bytes + 0x3c);
    if (pe < 64 || pe > 4096 || !range_ok(pe, 24, len))
        return fail("file has a bad PE offset");
    if (memcmp(bytes + pe, "PE\0\0", 4) != 0)
        return fail("file has no PE signature");
    if (rd16(bytes + pe + 4) != 0x8664)
        return fail("file is not an amd64 image");
    if ((rd16(bytes + pe + 22) & 0x2000) == 0)
        return fail("file is not a DLL");

    uint16_t sections = rd16(bytes + pe + 6);
    uint16_t optional_size = rd16(bytes + pe + 20);
    size_t optional = (size_t)pe + 24;
    if (sections < 1 || sections > MAX_SECTIONS || optional_size < 128 ||
        optional_size > 4096 || !range_ok(optional, optional_size, len))
        return fail("file has bad PE headers");
    if (rd16(bytes + optional) != 0x20b)
        return fail("file is not a PE32+ image");

    uint32_t size = rd32(bytes + optional + 56);
    uint32_t headers = rd32(bytes + optional + 60);
    uint32_t entry = rd32(bytes + optional + 16);
    if (size < 4096 || size > 0x80000000u || headers == 0 || headers > size ||
        entry >= size)
        return fail("file has an invalid image size or entry point");

    struct file_image file = {
        .bytes = bytes,
        .len = len,
        .image_base = rd64(bytes + optional + 24),
        .size = size,
        .headers = headers,
        .entry = entry,
        .optional = (uint32_t)optional,
        .optional_size = optional_size,
    };

    size_t table = optional + optional_size;
    if (!range_ok(table, (size_t)sections * 40, len))
        return fail("section table outside the file");

    file.sections = calloc(sections, sizeof *file.sections);
    if (!file.sections)
        return fail("out of memory");
    file.nsections = sections;

    for (size_t i = 0; i < sections; i++) {
        const uint8_t *row = bytes + table + i * 40;
        struct section *s = &file.sections[i];
        s->vsize = rd32(row + 8);
        s->rva = rd32(row + 12);
        s->raw_size = rd32(row + 16);
        s->raw = rd32(row + 20);
        s->flags = rd32(row + 36);
        if (!range_ok(s->rva, s->vsize, size) || !range_ok(s->raw, s->raw_size, len)) {
            file_free(&file);
            return fail("section %zu lies outside the image or file", i);
        }
    }

    if (!file_dir(&file, 5, &file.reloc) || !file_dir(&file, 1, &file.imports) ||
        !file_dir(&file, 9, &file.tls) || !file_dir(&file, 3, &file.exception)) {
        file_free(&file);
        return fail("file has a broken data directory");
    }

    *out = file;
    return true;
}

void file_free(struct file_image *file) {
    free(file->sections);
    *file = (struct file_image){0};
}

bool file_build(const struct file_image *file, uint8_t **out) {
    uint8_t *image = calloc(1, file->size);
    if (!image)
        return fail("out of memory for a %u byte image", file->size);

    memcpy(image, file->bytes, file->headers);
    for (size_t i = 0; i < file->nsections; i++) {
        const struct section *s = &file->sections[i];
        size_t copy = s->raw_size < s->vsize ? s->raw_size : s->vsize;
        if (copy)
            memcpy(image + s->rva, file->bytes + s->raw, copy);
    }

    *out = image;
    return true;
}

bool file_relocate(const struct file_image *file, uint8_t *image, uint64_t delta) {
    if (!file->reloc.present)
        return true;

    uint32_t rva = file->reloc.rva;
    uint32_t end = rva + file->reloc.size;
    if (end > file->size)
        return fail("relocation directory outside the image");

    while (rva + 8 <= end) {
        uint32_t page = rd32(image + rva);
        uint32_t block = rd32(image + rva + 4);
        if (block < 8 || rva + block > end)
            return fail("bad relocation block");

        for (uint32_t at = rva + 8; at + 2 <= rva + block; at += 2) {
            uint16_t entry = rd16(image + at);
            uint32_t kind = entry >> 12;
            size_t target = (size_t)page + (entry & 0xfff);
            if (target + 8 > file->size)
                return fail("relocation outside the image");

            switch (kind) {
            case 0:
                break;
            case 3:
                wr32(image + target, rd32(image + target) + (uint32_t)delta);
                break;
            case 10:
                wr64(image + target, rd64(image + target) + delta);
                break;
            default:
                return fail("unsupported relocation type %u", kind);
            }
        }
        rva += block;
    }
    return true;
}
