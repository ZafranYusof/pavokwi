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
    char q[260];
    /* find kernel32 entry's HashLinks, compute which bucket index it sits at.
       if hash(k32)=536cd652 then bucket should be 536cd652 & 31 = 18 */
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    unsigned char *k32e = 0;
    for (int k = 0; k < 40; k++) {
        if (*(void **)(cur + 0x30) == GetModuleHandleA("kernel32.dll")) { k32e = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (k32e) {
        unsigned char *hl = *(unsigned char **)(k32e + 0x70);
        wsprintfA(q, "h: k32 hl=%p\r\n", hl); lg(q);
        /* scan the table: find the bucket whose Flink equals hl */
        unsigned char *tbl = hl - 18*16;   /* if bucket is 18 */
        for (int z = 0; z < 32; z++) {
            unsigned char *bp = tbl + z*16;
            if (*(unsigned char **)bp == hl) {
                wsprintfA(q, "h: k32 sits in bucket %d\r\n", z); lg(q);
                break;
            }
        }
    }
    return TRUE;
}
