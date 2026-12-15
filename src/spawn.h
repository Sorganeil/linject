#ifndef SPAWN_H
#define SPAWN_H

#include <stdbool.h>

/* forks the command, waits for the game process in its tree, injects, then
   waits for the command to exit so Steam keeps tracking the game. */
bool spawn_inject(const char *dll, char *const *command);

#endif
