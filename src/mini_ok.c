#include <windows.h>
__declspec(dllexport) BOOL WINAPI PvkStart(void *base, void *er)
{
    (void)er;
    unsigned char *p = (unsigned char *)base;
    char m[128];
    wsprintfA(m, "base=%p mz=%c%c", base, p[0], p[1]);
    MessageBoxA(0, m, "pvk", MB_OK);
    return TRUE;
}
