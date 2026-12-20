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
    char q[300];
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p\r\n", (void*)gm); lg(q);
    void *p1 = GetProcAddress(gm, "PvkStart");
    wsprintfA(q, "h: GPA(PvkStart)=%p\r\n", p1); lg(q);
    /* the shim answers for our own module: the address must be inside our image */
    int inside = p1 && (uintptr_t)p1 >= (uintptr_t)base && (uintptr_t)p1 < (uintptr_t)base + 0x800000;
    wsprintfA(q, "h: GPA(PvkStart)_inside_image=%d\r\n", inside); lg(q);
    void *p2 = GetProcAddress(gm, "TiadaExportNi");
    wsprintfA(q, "h: GPA(missing)=%p (should be 0)\r\n", p2); lg(q);
    return TRUE;
}
