#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    char t[128];
    wsprintfA(t, "Reflective load OK\n\nbase: %p\nheaders wiped: %02x %02x",
              base, ((unsigned char*)base)[0], ((unsigned char*)base)[1]);
    MessageBoxA(0, t, "PAVOKWI - Fasa 0", MB_OK | MB_ICONINFORMATION);
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
