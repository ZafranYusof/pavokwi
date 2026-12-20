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
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    /* walk our own export table via export_rva (second arg) */
    unsigned char *b0 = (unsigned char *)base;
    unsigned char *pe = b0 + 0x3C;
    unsigned int ecrva = *(unsigned int *)(pe + 0x78);
    wsprintfA(q, "h: exportdir rva=%x\r\n", ecrva); lg(q);
    if (ecrva) {
        unsigned char *ed = b0 + ecrva;
        unsigned int nfun = *(unsigned int *)(ed + 0x14);
        unsigned int nnam = *(unsigned int *)(ed + 0x18);
        unsigned int afun = *(unsigned int *)(ed + 0x1C);
        unsigned int anam = *(unsigned int *)(ed + 0x20);
        unsigned int aord = *(unsigned int *)(ed + 0x24);
        wsprintfA(q, "h: nfun=%u nnam=%u\r\n", nfun, nnam); lg(q);
        if (nnam) {
            for (unsigned int i = 0; i < nnam && i < 8; i++) {
                unsigned int nrva = *(unsigned int *)(b0 + anam + i*4);
                char nm[64]; unsigned int j = 0;
                while (j < 60 && (b0 + nrva)[j]) { nm[j] = (char)(b0 + nrva)[j]; j++; }
                nm[j] = 0;
                wsprintfA(q, "h: exp%d '%s'\r\n", i, nm); lg(q);
            }
        }
    }
    return TRUE;
}
