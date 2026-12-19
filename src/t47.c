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
    unsigned char *k32e = 0, *nte = 0;
    void *k32 = GetModuleHandleA("kernel32.dll");
    void *nt = GetModuleHandleA("ntdll.dll");
    for (int k = 0; k < 60; k++) {
        if (*(void **)(cur + 0x30) == k32) k32e = cur;
        if (*(void **)(cur + 0x30) == nt) nte = cur;
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!k32e || !nte) { lg("h: entry hilang\r\n"); return TRUE; }
    wsprintfA(q, "h: k32 +108=%08x +80=%08x\r\n",
              *(unsigned int *)(k32e + 0x108), *(unsigned int *)(k32e + 0x80)); lg(q);
    wsprintfA(q, "h: ntd +108=%08x +80=%08x\r\n",
              *(unsigned int *)(nte + 0x108), *(unsigned int *)(nte + 0x80)); lg(q);
    wsprintfA(q, "h: k32 nameLen=%u\r\n", *(unsigned short *)(k32e + 0x48)); lg(q);
    return TRUE;
}
