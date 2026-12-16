#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *b, void *e)
{
    (void)b;(void)e;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\gmh.txt", FILE_APPEND_DATA, FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);
    char q[128];
    wsprintfA(q,"masuk sahaja\r\n");
    DWORD w; WriteFile(f,q,lstrlenA(q),&w,0);
    HMODULE a = GetModuleHandleA("kernel32.dll");
    wsprintfA(q,"selepas GMH a=%p\r\n",(void*)a);
    WriteFile(f,q,lstrlenA(q),&w,0);
    CloseHandle(f);
    return TRUE;
}
