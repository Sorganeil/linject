# linject

Maps a DLL into a Windows game running under Wine or Proton, from Linux.

```sh
sudo ./linject <pid> <dll>
```

It finds a hot import in the game's IAT (`QueryPerformanceCounter`, `PeekMessageW`
and a few others), writes a small stub into unused padding, and points the import
at it. The stub runs one command per call, which lets the injector use
`VirtualAlloc`, `GetProcAddress` and the rest from outside the process. The DLL is
then built in memory: sections copied, relocations applied, imports resolved, TLS
set up, entry point called. The import goes back afterwards.

`LoadLibrary` never sees the payload, so the image stays out of the module list
and nothing is written to the prefix.

## Steam launch option

```text
/path/to/linject --spawn /path/to/mod.dll -- %command%
```

linject forks the command, waits for the game process in its tree, injects, then
waits for the game to exit so Steam keeps tracking it. As an ancestor of the game
it needs no sudo and no ptrace scope change.

## Access

Attaching to a game that is already running makes linject a sibling, and
`/proc/<pid>/mem` is gated by ptrace access rules. Three ways through:

- run with `sudo`, which has `CAP_SYS_PTRACE` and skips the scope check
- set `kernel.yama.ptrace_scope=0`
- make linject the game's parent, for example
  `wine game.exe & pid=$!; exec ./linject $pid mod.dll`

## Build

```sh
./build.sh          # release build, binary at ./linject
./build.sh --debug
./build.sh --test   # wine fixture
```

Needs a C23 compiler, CMake and Ninja. The test also needs Wine and
`x86_64-w64-mingw32-gcc`.

## Limits

- amd64 only.
- the target has to be a Wine/Proton process with `kernel32.dll` mapped.
- the DLL is validated before anything is written, and the import slot is
  restored on every failure path.

GPL-3.0, see `LICENSE`.
