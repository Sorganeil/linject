#include <windows.h>

#include <stdio.h>
#include <stdlib.h>

static void marker(const char *name, const char *text) {
    char dir[MAX_PATH] = {0};
    if (!GetEnvironmentVariableA("LINJECT_FIXTURE_OUT", dir, sizeof dir))
        return;

    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\%s", dir, name);
    FILE *file = fopen(path, "wb");
    if (!file)
        return;
    fputs(text, file);
    fclose(file);
}

#ifdef FIXTURE_DLL
BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        char text[128];
        snprintf(text, sizeof text, "pid=%lu base=%p\n",
                 (unsigned long)GetCurrentProcessId(), (void *)self);
        marker("dll.txt", text);
        DisableThreadLibraryCalls(self);
    }
    return TRUE;
}
#else
int main(void) {
    marker("exe.txt", "up\n");
    static volatile LONGLONG ticks;

    int ms = 120000;
    char text[32];
    if (GetEnvironmentVariableA("LINJECT_FIXTURE_MS", text, sizeof text))
        ms = atoi(text);
    int rounds = ms / 50;
    if (rounds < 1)
        rounds = 1;

    for (int i = 0; i < rounds; i++) {
        Sleep(50);

        /* keep the hot imports warm so the hook fires promptly */
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        ticks += now.QuadPart;

        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}
#endif
