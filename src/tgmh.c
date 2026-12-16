#include <windows.h>
#include <psapi.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *b, void *e)
{
    (void)b;(void)e;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\gmh.txt", FILE_APPEND_DATA, FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);
    char q[256];
    HMODULE a = GetModuleHandleA("kernel32.dll");
    HMODULE c = GetModuleHandleA("peb95.dll");
    wsprintfA(q,"k32=%p peb95=%p\r\n",(void*)a,(void*)c);
    DWORD w; WriteFile(f,q,lstrlenA(q),&w,0);
    HMODULE mods[64]; DWORD need=0;
    int ok = EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need);
    wsprintfA(q,"enum=%d n=%lu\r\n", ok, (unsigned long)(need/sizeof(HMODULE)));
    WriteFile(f,q,lstrlenA(q),&w,0);
    CloseHandle(f);
    return TRUE;
}
