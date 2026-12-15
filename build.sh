#!/usr/bin/env bash
# build linject and drop the binary next to this script
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
build="$root/build"
kind="Release"
jobs="$(nproc)"
run_tests=0
sanitize=0

while (($#)); do
    case "$1" in
    --debug)
        kind="Debug"
        ;;
    --sanitize)
        sanitize=1
        kind="Debug"
        ;;
    --test)
        run_tests=1
        ;;
    --clean)
        rm -rf -- "$root/build" "$root/build-asan"
        ;;
    --jobs)
        jobs="$2"
        shift
        ;;
    -h | --help)
        echo "usage: ./build.sh [--debug] [--sanitize] [--test] [--clean] [--jobs N]"
        exit 0
        ;;
    *)
        echo "build.sh: unknown option $1" >&2
        exit 2
        ;;
    esac
    shift
done

if ((sanitize)); then
    build="$root/build-asan"
fi

cmake_args=(-S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE="$kind")
if ((sanitize)); then
    flags="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
    cmake_args+=(-DCMAKE_C_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS="$flags")
fi

cmake "${cmake_args[@]}"
cmake --build "$build" -j "$jobs"
if ((sanitize)); then
    echo "built $build/linject (sanitized)"
else
    cp -- "$build/linject" "$root/linject"
    echo "built $root/linject"
fi

if ((run_tests)); then
    cmake --build "$build" --target fixtures -j "$jobs"
    test_dir="$build/test"
    rm -rf -- "$test_dir"
    mkdir -p -- "$test_dir"

    status=0
    "$root/tests/injector.sh" "$build/linject" "$build/fixture.exe" \
        "$build/fixture.dll" "$test_dir" || status=$?

    WINEPREFIX="$test_dir/pfx" wineserver -k 2>/dev/null || true

    if ((status != 0)); then
        echo "injector test failed" >&2
        exit 1
    fi
    if ! grep -q 'base=' "$test_dir/out/dll.txt" 2>/dev/null; then
        echo "injector test: the dll never ran" >&2
        exit 1
    fi
    cat "$test_dir/out/dll.txt"
    echo "injector test passed"

    spawn_dir="$build/test-spawn"
    rm -rf -- "$spawn_dir"
    mkdir -p -- "$spawn_dir/out"

    status=0
    WINEPREFIX="$spawn_dir/pfx" \
        WINEDEBUG="-all" \
        WINEDLLOVERRIDES="mscoree,mshtml=" \
        LINJECT_FIXTURE_MS="4000" \
        LINJECT_FIXTURE_OUT="Z:$(printf '%s' "$spawn_dir/out" | tr '/' '\\')" \
        "$build/linject" --spawn "$build/fixture.dll" -- wine "$build/fixture.exe" \
        || status=$?

    WINEPREFIX="$spawn_dir/pfx" wineserver -k 2>/dev/null || true

    if ((status != 0)); then
        echo "spawn test failed" >&2
        exit 1
    fi
    if ! grep -q 'base=' "$spawn_dir/out/dll.txt" 2>/dev/null; then
        echo "spawn test: the dll never ran" >&2
        exit 1
    fi
    cat "$spawn_dir/out/dll.txt"
    echo "spawn test passed"
fi
