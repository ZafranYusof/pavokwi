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
    unsigned char *b0 = (unsigned char *)base;
    unsigned int lf = *(unsigned int *)(b0 + 0x3C);
    unsigned int ecrva = *(unsigned int *)(b0 + lf + 0x88);
    unsigned char *ed = b0 + ecrva;
    unsigned int nfun = *(unsigned int *)(ed + 0x14);
    unsigned int nnam = *(unsigned int *)(ed + 0x18);
    unsigned int afun = *(unsigned int *)(ed + 0x1C);
    unsigned int anam = *(unsigned int *)(ed + 0x20);
    unsigned int aord = *(unsigned int *)(ed + 0x24);
    wsprintfA(q, "h: nfun=%u nnam=%u afun=%x anam=%x aord=%x\r\n", nfun, nnam, afun, anam, aord); lg(q);
    unsigned int nrva = *(unsigned int *)(b0 + anam);
    unsigned int ord = *(unsigned short *)(b0 + aord);
    unsigned int frva = *(unsigned int *)(b0 + afun + ord * 4);
    wsprintfA(q, "h: nrva=%x ord=%u frva=%x\r\n", nrva, ord, frva); lg(q);
    char nm[64]; unsigned int j = 0;
    while (j < 60 && *(b0 + nrva + j)) { nm[j] = (char)*(b0 + nrva + j); j++; }
    nm[j] = 0;
    wsprintfA(q, "h: name='%s'\r\n", nm); lg(q);
    HMODULE gm = GetModuleHandleA("pvk.dll");
    void *p1 = GetProcAddress(gm, nm);
    wsprintfA(q, "h: GPA(name)=%p\r\n", p1); lg(q);
    void *p2 = GetProcAddress(gm, (LPCSTR)(uintptr_t)ord);
    wsprintfA(q, "h: GPA(ord %u)=%p\r\n", ord, p2); lg(q);
    return TRUE;
}
