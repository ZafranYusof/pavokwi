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
    char q[200];
    const char *names[] = {"pvk.dll","PVK.DLL","pvk","PVK","pvk.dll ",0};
    for (int i = 0; names[i]; i++) {
        HMODULE m = GetModuleHandleA(names[i]);
        wsprintfA(q, "h: '%s' -> %p\r\n", names[i], (void*)m);
        lg(q);
    }
    return TRUE;
}
