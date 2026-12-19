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
    if (!k32e) { lg("h: k32 tiada\r\n"); return TRUE; }
    unsigned char *hl = *(unsigned char **)(k32e + 0x70);
    /* the bucket head must be a heap allocation (LdrpHashTable is dynamic now).
       Scan the whole process heap region by walking the PEB's heap lists. */
    unsigned char *heap = *(unsigned char **)(peb + 0x20);
    wsprintfA(q, "h: heap=%p hl=%p\r\n", heap, hl); lg(q);
    /* walk heap segments looking for a pointer to hl */
    int found = 0;
    unsigned char *seg = *(unsigned char **)(heap + 0x30);   /* SegmentList head-ish */
    for (int s = 0; s < 8 && seg; s++) {
        for (unsigned char *p = seg; p < seg + 0x10000; p += 8) {
            if (*(unsigned char **)p == hl) {
                wsprintfA(q, "h: slot %p seg+%x\r\n", p, (unsigned)(p - seg));
                lg(q);
                if (++found > 2) break;
            }
        }
        seg = *(unsigned char **)seg;
    }
    if (!found) lg("h: tiada dalam heap\r\n");
    return TRUE;
}
