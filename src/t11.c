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
    /* dump the live hash table region around the bucket ntdll's HashLinks sits in */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef struct { struct E *f,*b; } LE;
    typedef struct { USHORT L,M; WCHAR *B; } US;
    typedef struct E {
        struct E *f1,*b1,*f2,*b2,*f3,*b3;
        void *base; void *ep; unsigned sz; void *full; US FullName; US BaseName;
    } E;
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    E *cur = *(E **)(ldr + 0x10);
    E *end = (E *)ldr;
    for (int k = 0; k < 12 && cur && (void*)cur != ldr; k++) {
        if (cur->base == (void*)nt) {
            char q[200];
            void *hl = *(void **)((unsigned char*)cur + 0x70);
            unsigned hh = *(unsigned*)((unsigned char*)cur + 0x80);
            wsprintfA(q, "h: nt hl=%p hh=%08x idx31=%u\r\n", hl, hh, hh & 31);
            lg(q);
            /* candidates: what sits 16 bytes before hl */
            void *pv = *(void **)((unsigned char*)hl - 16);
            void *nx = *(void **)((unsigned char*)hl + 8);
            wsprintfA(q, "h: hl-16=%p hl+8=%p\r\n", pv, nx);
            lg(q);
            break;
        }
        cur = cur->f1;
    }
    return TRUE;
}
