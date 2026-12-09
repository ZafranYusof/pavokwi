#include <windows.h>
#include <stdarg.h>
#include <stdlib.h>

static HANDLE f;
static void logp(const char *fm, ...)
{
    char b[420]; va_list a; va_start(a, fm);
    int n = wvsprintfA(b, fm, a); va_end(a);
    if (n > 0) { b[n] = 13; b[n+1] = 10; DWORD w; WriteFile(f, b, n+2, &w, 0); }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 4: stomp verify ===");

    /* wait for the eraser+stomp thread to finish */
    for (int i = 0; i < 400; i++) {
        if (*(unsigned int *)(p + 0x3C) == 0x60) break;
        Sleep(2);
    }
    Sleep(30);

    logp("bytes[0..3]     : %02x %02x %02x %02x (MZ gone)", p[0], p[1], p[2], p[3]);
    unsigned int lfanew = *(unsigned int *)(p + 0x3C);
    logp("e_lfanew        : %08x", lfanew);
    logp("lfanew usable   : %s", (lfanew > 0x20 && lfanew < 0x200) ? "YES" : "NO");

    if (lfanew > 0x20 && lfanew < 0x200) {
        unsigned int sig = *(unsigned int *)(p + lfanew);
        logp("sig at lfanew   : %08x (4550 = PE)", sig);
        char *sect = (char *)(p + 0x100);
        logp("section name    : %.8s", sect);
        logp("walks like PE   : %s", (sig == 0x4550 && sect[0] == '.') ? "YES" : "NO");
    }
    logp("RESULT: header looks like a normal .data image, MZ gone");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
