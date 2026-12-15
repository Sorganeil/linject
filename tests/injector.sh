#!/usr/bin/env bash
# starts the wine fixture, then execs linject so it is the fixture's parent.
# being the parent is enough for /proc/<pid>/mem under yama ptrace_scope=1.
set -euo pipefail

linject="$1"
exe="$2"
dll="$3"
dir="$4"

export WINEPREFIX="$dir/pfx"
export WINEDEBUG="-all"
export WINEDLLOVERRIDES="mscoree,mshtml="
export LINJECT_FIXTURE_OUT="Z:$(printf '%s' "$dir/out" | tr '/' '\\')"

mkdir -p "$dir/out"
wine "$exe" >"$dir/wine.log" 2>&1 &
pid=$!

for _ in $(seq 1 160); do
    [[ -f "$dir/out/exe.txt" ]] && break
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$dir/wine.log" >&2
        echo "fixture exited before it was ready" >&2
        exit 1
    fi
    sleep 0.25
done

[[ -f "$dir/out/exe.txt" ]] || {
    cat "$dir/wine.log" >&2
    echo "fixture did not start" >&2
    exit 1
}

# exec keeps the shell pid, so the wine child stays a child of linject
exec "$linject" -v "$pid" "$dll"
