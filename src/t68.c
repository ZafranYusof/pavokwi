void *pvk_resolve(void *base, const char *name);
void *pvk_resolve_ord(void *base, unsigned ord);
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
    unsigned char *b = (unsigned char *)base;
    unsigned int lf = *(unsigned int *)(b + 0x3C);
    wsprintfA(q, "h: base=%p lf=%x\r\n", base, lf); lg(q);
    unsigned int ec = *(unsigned int *)(b + lf + 0x88);
    unsigned int esz = *(unsigned int *)(b + lf + 0x8C);
    wsprintfA(q, "h: ec=%x esz=%x\r\n", ec, esz); lg(q);
    unsigned char *ed = b + ec;
    unsigned int nnam = *(unsigned int *)(ed + 0x18), anam = *(unsigned int *)(ed + 0x20);
    wsprintfA(q, "h: nnam=%u anam=%x\r\n", nnam, anam); lg(q);
    if (nnam) {
        unsigned int nrva = *(unsigned int *)(b + anam);
        wsprintfA(q, "h: nrva=%x first='%s'\r\n", nrva, (char *)(b + nrva)); lg(q);
    }
    void *r = pvk_resolve((void*)base, "PvkStart");
    wsprintfA(q, "h: resolve=%p\r\n", r); lg(q);
    return TRUE;
}
