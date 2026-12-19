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
    wsprintfA(q, "h: gmh=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    typedef void *(__stdcall *pSB)(void);
    pSB sb = (pSB)GetProcAddress(gm, "pvk_self_base");
    wsprintfA(q, "h: GetProcAddress(pvk_self_base)=%p\r\n", (void*)sb); lg(q);
    if (sb) {
        void *r = sb();
        wsprintfA(q, "h: pvk_self_base()=%p\r\n", r); lg(q);
    }
    return TRUE;
}
