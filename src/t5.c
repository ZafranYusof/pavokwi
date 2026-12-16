#include <winsock2.h>
#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *b, void *e)
{
    (void)b;(void)e;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\gmh.txt", FILE_APPEND_DATA, FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);
    DWORD w;
    WriteFile(f,"masuk\r\n",7,&w,0);
    HMODULE a = GetModuleHandleA("kernel32.dll");
    WriteFile(f, a ? "GMH BERJAYA\r\n" : "GMH GAGAL\r\n", a ? 13 : 10, &w, 0);
    CloseHandle(f);
    return TRUE;
}
