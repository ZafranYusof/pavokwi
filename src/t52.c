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
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p\r\n", (void*)gm); lg(q);
    unsigned int ecrva = *(unsigned int *)(b0 + 0x3C + 0x78 + 0x10);
    wsprintfA(q, "h: exportdir rva=%x\r\n", ecrva); lg(q);
    if (ecrva) {
        unsigned char *ed = b0 + ecrva;
        unsigned int nnam = *(unsigned int *)(ed + 0x18);
        unsigned int anam = *(unsigned int *)(ed + 0x20);
        wsprintfA(q, "h: nnam=%u anam=%x\r\n", nnam, anam); lg(q);
        for (unsigned int k = 0; k < nnam && k < 6; k++) {
            unsigned int nrva = *(unsigned int *)(b0 + anam + k*4);
            char nm[64]; unsigned int j = 0;
            while (j < 60 && *(b0 + nrva + j)) { nm[j] = (char)*(b0 + nrva + j); j++; }
            nm[j] = 0;
            void *p = GetProcAddress(gm, nm);
            wsprintfA(q, "h: exp%d '%s' -> %p\r\n", k, nm, p); lg(q);
        }
    }
    return TRUE;
}
