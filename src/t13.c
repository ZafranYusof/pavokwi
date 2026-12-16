#include <winsock2.h>
#include <windows.h>
static void lg(const char *s)
{
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, s, lstrlenA(s), &w, 0); CloseHandle(f); }
}
__declspec(dllexport) BOOL WINAPI PvkStart(void *base, void *er)
{
    (void)base; (void)er;
    lg("h: masuk\r\n");
    char q[220];
    HMODULE self1 = 0, self2 = 0;
    BOOL b1 = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)&PvkStart, &self1);
    b1 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)&PvkStart, &self2);
    wsprintfA(q, "h: gmh-ex-a=%d %p | ex-w=%d %p | base=%p\r\n", b1, self1, b1, self2, base);
    lg(q);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    wsprintfA(q, "h: k32=%p\r\n", (void*)k); lg(q);
    return TRUE;
}
