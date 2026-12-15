#include "error.h"
#include "log.h"
#include "mapper.h"
#include "spawn.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static void usage(const char *name) {
    fprintf(stderr,
            "usage: %s [-v] <pid> <dll>\n"
            "       %s [-v] --spawn <dll> -- <command...>\n"
            "\n"
            "hooks a frame loop import in the game, maps the dll by hand, then puts\n"
            "the import back. nothing runs inside the prefix and LoadLibrary is not\n"
            "used for the payload.\n"
            "\n"
            "  --spawn      start the command, inject into its game process, then wait\n"
            "  -v, --verbose  show the module, import and addresses it picks\n"
            "  -h, --help     this text\n"
            "\n"
            "Steam launch option:\n"
            "  %s --spawn /path/mod.dll -- %%command%%\n",
            name, name, name);
}

static bool number(const char *text, pid_t *out) {
    char *end = nullptr;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno || !end || *end || value <= 0 || value > 0x7fffffff)
        return false;
    *out = (pid_t)value;
    return true;
}

int main(int argc, char **argv) {
    const char *pid_text = nullptr, *dll = nullptr;
    char **command = nullptr;
    bool spawn = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            command = &argv[i + 1];
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(argv[0]);
            return 0;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            verbose = true;
            continue;
        }
        if (strcmp(arg, "--spawn") == 0) {
            spawn = true;
            if (++i >= argc) {
                usage(argv[0]);
                return 2;
            }
            dll = argv[i];
            continue;
        }
        if (arg[0] == '-' && arg[1]) {
            fprintf(stderr, "linject: unknown option %s\n", arg);
            usage(argv[0]);
            return 2;
        }
        if (!pid_text)
            pid_text = arg;
        else if (!dll)
            dll = arg;
        else {
            usage(argv[0]);
            return 2;
        }
    }

    if (spawn) {
        if (!dll || !command || !command[0]) {
            usage(argv[0]);
            return 2;
        }
        return spawn_inject(dll, command) ? 0 : 1;
    }

    if (!pid_text || !dll) {
        usage(argv[0]);
        return 2;
    }

    pid_t pid;
    if (!number(pid_text, &pid)) {
        fprintf(stderr, "linject: %s is not a pid\n", pid_text);
        return 2;
    }

    uintptr_t base = 0;
    if (!inject(pid, dll, &base)) {
        fprintf(stderr, "linject: %s\n", last_error());
        return 1;
    }

    printf("mapped %s into %d at %#lx\n", dll, (int)pid, (unsigned long)base);
    return 0;
}
