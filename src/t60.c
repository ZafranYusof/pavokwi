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
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    void *root = *(void **)(nt + 0x1d7480);
    unsigned int fl = *(unsigned int *)(nt + 0x1d7488);
    wsprintfA(q, "h: root=%p flag=%08x\r\n", root, fl); lg(q);
    /* walk left spine then dump a few nodes */
    void *cur = root; int n = 0;
    while (cur && n < 20) {
        unsigned char *e = (unsigned char *)cur - 0xC8;
        wsprintfA(q, "h: n%d node=%p base=%p nameLen=%u L=%p R=%p\r\n", n, cur,
            *(void **)(e + 0x30), *(unsigned short *)(e + 0x48), *(void **)cur, *(void **)((char*)cur+8)); lg(q);
        cur = *(void **)cur;   /* left */
        n++;
        if (n > 3 && n < 20) cur = *(void **)cur;
    }
    return TRUE;
}
