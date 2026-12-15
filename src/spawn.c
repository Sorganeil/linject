#include "spawn.h"

#include "error.h"
#include "log.h"
#include "mapper.h"
#include "proc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SPAWN_TICKS 600 /* 60 seconds at 100 ms */
#define RETRY_TICKS 10

static pid_t child_pid;

static void forward(int sig) {
    if (child_pid > 0)
        kill(child_pid, sig);
}

static pid_t parent_of(pid_t pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);

    FILE *file = fopen(path, "re");
    if (!file)
        return 0;

    char line[256];
    pid_t parent = 0;
    while (fgets(line, sizeof line, file))
        if (sscanf(line, "PPid: %d", &parent) == 1)
            break;
    fclose(file);
    return parent;
}

static bool descendant(pid_t pid, pid_t ancestor) {
    for (int depth = 0; depth < 64; depth++) {
        if (pid == ancestor)
            return true;
        pid_t parent = parent_of(pid);
        if (parent <= 0 || parent == pid)
            return false;
        pid = parent;
    }
    return false;
}

static bool ends_with(const char *text, const char *suffix) {
    size_t text_len = strlen(text), suffix_len = strlen(suffix);
    return text_len >= suffix_len &&
           strcasecmp(text + text_len - suffix_len, suffix) == 0;
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* the exe named in the launch command, if there is one */
static const char *wanted_exe(char *const *command) {
    const char *found = nullptr;
    for (size_t i = 0; command[i]; i++)
        if (ends_with(command[i], ".exe"))
            found = command[i];
    return found ? base_name(found) : nullptr;
}

static bool system_exe(const char *name) {
    static const char *const names[] = {
        "services.exe", "explorer.exe", "winedevice.exe", "plugplay.exe",
        "svchost.exe",  "rpcss.exe",    "conhost.exe",    "wineboot.exe",
        "tabtip.exe",   "start.exe",    "rundll32.exe",   "cmd.exe",
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (strcasecmp(name, names[i]) == 0)
            return true;
    return false;
}

static bool has_exe(const struct maps *maps, const char *wanted) {
    for (size_t i = 0; i < maps->n; i++) {
        const struct mapping *row = &maps->v[i];
        if (row->offset != 0 || !row->path)
            continue;
        const char *name = base_name(row->path);
        if (wanted) {
            if (strcasecmp(name, wanted) == 0)
                return true;
        } else if (ends_with(name, ".exe") && !system_exe(name)) {
            return true;
        }
    }
    return false;
}

static bool find_game(pid_t ancestor, const char *wanted, pid_t *out) {
    DIR *proc = opendir("/proc");
    if (!proc)
        return false;

    bool found = false;
    struct dirent *entry;
    while ((entry = readdir(proc))) {
        if (!isdigit((unsigned char)entry->d_name[0]))
            continue;

        pid_t pid = (pid_t)atoi(entry->d_name);
        if (pid <= 0 || pid == getpid() || !descendant(pid, ancestor))
            continue;

        struct maps maps = {0};
        if (!maps_load(pid, &maps))
            continue;

        found = maps_module(&maps, "kernel32.dll") != nullptr && has_exe(&maps, wanted);
        maps_free(&maps);

        if (found) {
            *out = pid;
            break;
        }
    }

    closedir(proc);
    return found;
}

bool spawn_inject(const char *dll, char *const *command) {
    pid_t child = fork();
    if (child < 0)
        return fail("fork: %s", strerror(errno));

    if (child == 0) {
        execvp(command[0], command);
        fprintf(stderr, "linject: exec %s: %s\n", command[0], strerror(errno));
        _exit(127);
    }

    child_pid = child;
    signal(SIGINT, forward);
    signal(SIGTERM, forward);
    signal(SIGHUP, forward);

    const char *wanted = wanted_exe(command);
    struct timespec pause = {.tv_nsec = 100000000};
    bool injected = false, child_done = false;
    int status = 0;
    int misses = 0;

    for (int tick = 0; tick < SPAWN_TICKS && !injected && !child_done; tick++) {
        pid_t game = 0;
        if (find_game(getpid(), wanted, &game)) {
            uintptr_t base = 0;
            if (inject(game, dll, &base)) {
                note("mapped %s into %d at %#lx", dll, (int)game, (unsigned long)base);
                injected = true;
                break;
            }
            /* the exe can be mapped before its imports are resolved */
            if (++misses % RETRY_TICKS == 0)
                debug("game %d not ready: %s", (int)game, last_error());
        }

        nanosleep(&pause, nullptr);
        if (waitpid(child, &status, WNOHANG) == child)
            child_done = true;
    }

    if (!injected && !child_done)
        note("gave up waiting for the game process");

    if (!child_done)
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;

    child_pid = 0;
    return injected;
}
