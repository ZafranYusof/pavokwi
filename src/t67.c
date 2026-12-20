void *pvk_resolve(void *base, const char *name);
void *pvk_resolve_ord(void *base, unsigned ord);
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
    void *r1 = pvk_resolve((void*)base, "PvkStart");
    wsprintfA(q, "h: self_resolve(PvkStart)=%p want=%p\r\n", r1, base); lg(q);
    void *r2 = pvk_resolve_ord((void*)base, 1);
    wsprintfA(q, "h: self_resolve_ord(1)=%p\r\n", r2); lg(q);
    void *r3 = pvk_resolve((void*)base, "NoSuchExport");
    wsprintfA(q, "h: self_resolve(bad)=%p\r\n", r3); lg(q);
    /* does the resolved pointer actually work? call it via export_rva path */
    return TRUE;
}
