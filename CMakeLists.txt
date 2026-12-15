cmake_minimum_required(VERSION 3.25)

project(linject VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(linject
    src/main.c
    src/mapper.c
    src/pe.c
    src/proc.c
    src/stub.c
    src/spawn.c
    src/error.c
    src/log.c
)

target_compile_definitions(linject PRIVATE _GNU_SOURCE)
target_compile_options(linject PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes
)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    target_compile_options(linject PRIVATE -O2)
endif()

# the windows fixtures only exist for the wine test
find_program(MINGW x86_64-w64-mingw32-gcc)
if(MINGW)
    add_custom_command(
        OUTPUT ${CMAKE_BINARY_DIR}/fixture.exe
        COMMAND ${MINGW} -O0 -o ${CMAKE_BINARY_DIR}/fixture.exe
                ${CMAKE_SOURCE_DIR}/tests/fixture.c -luser32
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixture.c
        COMMENT "Building fixture.exe"
        VERBATIM
    )
    add_custom_command(
        OUTPUT ${CMAKE_BINARY_DIR}/fixture.dll
        COMMAND ${MINGW} -O2 -shared -DFIXTURE_DLL
                -o ${CMAKE_BINARY_DIR}/fixture.dll
                ${CMAKE_SOURCE_DIR}/tests/fixture.c -luser32
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixture.c
        COMMENT "Building fixture.dll"
        VERBATIM
    )
    add_custom_target(fixtures DEPENDS
        ${CMAKE_BINARY_DIR}/fixture.exe
        ${CMAKE_BINARY_DIR}/fixture.dll
    )
endif()

install(TARGETS linject RUNTIME DESTINATION bin)
