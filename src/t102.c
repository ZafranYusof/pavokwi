#include <windows.h>
static void lg(const char *fmt, ...)
{
    char b[400]; va_list a; va_start(a, fmt); int n = wvsprintfA(b, fmt, a); va_end(a);
    if (n <= 0) return;
    b[n] = 13; b[n + 1] = 10;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, b, n + 2, &w, 0); CloseHandle(f); }
}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    /* exactly like t13: UNCHANGED_REFCOUNT */
    HMODULE h1 = 0;
    BOOL b1 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)&PvkStart, &h1);
    lg("y: unchanged=%d h=%p", b1, (void*)h1);
    /* now without UNCHANGED_REFCOUNT - this takes a reference */
    HMODULE h2 = 0;
    BOOL b2 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)&PvkStart, &h2);
    lg("y: refcounted=%d h=%p", b2, (void*)h2);
    char fn[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameA((HMODULE)base, fn, MAX_PATH);
    lg("y: filename n=%lu '%s'", n, fn);
    return 1;
}
