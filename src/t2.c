#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *b, void *e)
{
    (void)b;(void)e;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\gmh.txt", FILE_APPEND_DATA, FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    char q[256];
    HMODULE a = GetModuleHandleA("kernel32.dll");
    HMODULE c = GetModuleHandleA("peb95.dll");
    HMODULE d = GetModuleHandleA("tgmh.dll");
    wsprintfA(q,"k32=%p peb95=%p tgmh=%p\r\n",(void*)a,(void*)c,(void*)d);
    DWORD w; WriteFile(f,q,lstrlenA(q),&w,0); CloseHandle(f);
    return TRUE;
}
