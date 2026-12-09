#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *b, void *e)
{
    (void)b; (void)e;
    HMODULE w = LoadLibraryA("ws2_32.dll");
    HMODULE k = GetModuleHandleA("kernel32.dll");
    char m[256];
    void *p1 = w ? GetProcAddress(w, "WSAStartup") : 0;
    void *p2 = w ? GetProcAddress(w, "socket") : 0;
    void *p3 = k ? GetProcAddress(k, "CreateProcessA") : 0;
    typedef int (__stdcall *pW)(WORD, void*);
    int rc = -1;
    char wd[512];
    if (p1) rc = ((pW)p1)(0x0202, wd);
    wsprintfA(m, "ws2_32=%p WSAStartup=%p socket=%p CreateProcess=%p rc=%d err=%lu",
              (void*)w, p1, p2, p3, rc, GetLastError());
    MessageBoxA(0, m, "probe", MB_OK);
    return TRUE;
}
