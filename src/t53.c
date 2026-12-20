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
    wsprintfA(q, "h: lfanew=%x\r\n", lf); lg(q);
    if (lf < 0x400) {
        unsigned int ecrva = *(unsigned int *)(b0 + lf + 0x88);
        unsigned int esize = *(unsigned int *)(b0 + lf + 0x8C);
        wsprintfA(q, "h: dir0 rva=%x size=%x\r\n", ecrva, esize); lg(q);
        if (ecrva) {
            unsigned char *ed = b0 + ecrva;
            unsigned int nnam = *(unsigned int *)(ed + 0x18);
            unsigned int anam = *(unsigned int *)(ed + 0x20);
            wsprintfA(q, "h: nnam=%u anam=%x\r\n", nnam, anam); lg(q);
        }
    }
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p\r\n", (void*)gm); lg(q);
    void *p1 = GetProcAddress(gm, "PvkStart");
    wsprintfA(q, "h: GPA(PvkStart)=%p want=%p\r\n", p1, base); lg(q);
    return TRUE;
}
