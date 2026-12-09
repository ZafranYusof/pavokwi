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

__declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x)
{
    (void)h; (void)x;
    if (r != DLL_PROCESS_ATTACH) return TRUE;

    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);

    HMODULE me = 0;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                       GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&DllMain, &me);

    logp("[P] running reflectively");
    logp("[P] own base %p", me);
    logp("[P] headers: %02x %02x (00 = wiped)", *(unsigned char *)me, *((unsigned char *)me + 1));

    char path[MAX_PATH] = {0};
    GetModuleFileNameA(me, path, MAX_PATH);
    logp("[P] module path: %s", path[0] ? path : "(none)");
    logp("[P] payload OK");
    return TRUE;
}
