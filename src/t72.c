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
    unsigned char *rbx = *(unsigned char **)(nt + 0x1d7480);
    unsigned long long fl = *(unsigned long long *)(nt + 0x1d7488);
    int edx = (int)(fl & 1);
    wsprintfA(q, "h: root=%p flag=%llx xor=%d\r\n", rbx, fl, edx); lg(q);
    unsigned char *target = (unsigned char *)base;
    int steps = 0;
    while (rbx && steps < 40) {
        steps++;
        unsigned char *dllbase = *(unsigned char **)(rbx - 0x98);
        unsigned int size = *(unsigned int *)(rbx - 0x88);
        wsprintfA(q, "h: s%d node=%p dll=%p size=%x\r\n", steps, rbx, dllbase, size); lg(q);
        if (target < dllbase) {
            unsigned char *L = *(unsigned char **)(rbx);
            if (edx && L) L = (unsigned char *)((unsigned long long)L ^ (unsigned long long)rbx);
            wsprintfA(q, "h:   left -> %p\r\n", L); lg(q);
            rbx = L;
        } else if (target < dllbase + size) {
            lg("h:   FOUND\r\n"); break;
        } else {
            unsigned char *R = *(unsigned char **)(rbx + 8);
            if (edx && R) R = (unsigned char *)((unsigned long long)R ^ (unsigned long long)rbx);
            wsprintfA(q, "h:   right -> %p\r\n", R); lg(q);
            rbx = R;
        }
    }
    return TRUE;
}
