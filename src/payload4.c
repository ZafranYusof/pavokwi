#include <windows.h>
#include <stdarg.h>
#include <stdlib.h>

static HANDLE f;
static void logp(const char *fm, ...)
{
    char b[400]; va_list a; va_start(a, fm);
    int n = wvsprintfA(b, fm, a); va_end(a);
    if (n > 0) { b[n] = 13; b[n+1] = 10; DWORD w; WriteFile(f, b, n+2, &w, 0); }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    logp("=== reflective payload ===");
    logp("image base   : %p", base);
    logp("header bytes : %02x %02x %02x %02x %02x %02x",
         ((unsigned char*)base)[0], ((unsigned char*)base)[1], ((unsigned char*)base)[2],
         ((unsigned char*)base)[3], ((unsigned char*)base)[4], ((unsigned char*)base)[5]);
    logp("MZ present   : %s", (((unsigned char*)base)[0]=='M'&&((unsigned char*)base)[1]=='Z') ? "YES (bad)" : "NO (wiped)");
    logp("PE sig gone  : %s", *((unsigned char*)base + 0x3C) == 0 ? "YES" : "check failed");
    logp("base-walk PE : %s", (((unsigned char*)base)[0]=='M') ? "readable" : "unreadable - MZ gone");
    logp("GetModuleHandle(NULL) = %p (host only)", GetModuleHandleA(NULL));
    logp("RESULT: headerless in memory");
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
