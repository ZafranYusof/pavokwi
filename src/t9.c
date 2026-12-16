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
    /* our own entry is the one with the image base == base arg. print full name + flags */
    typedef struct { USHORT L, M; WCHAR *B; } US;
    typedef struct E { struct E *f1,*b1,*f2,*b2,*f3,*b3; void *im; void *ep; unsigned s; } E;
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    E *x = *(E **)(ldr + 0x10);
    int n = 0;
    while (x && n < 60) {
        {
            char nbx[80]; US *nmx = (US*)((unsigned char*)x + 0x58);
            unsigned kx = 0; while (kx < nmx->L/2 && kx < 60) { nbx[kx] = (char)nmx->B[kx]; kx++; } nbx[kx]=0;
            if (!lstrcmpiA(nbx, "kernel32.dll")) {
                char qq[200];
                wsprintfA(qq, "K32 flags=%08x len=%u fullu=%u name='%s'\r\n",
                          *(unsigned*)((unsigned char*)x+0x68), nmx->L, ((US*)((unsigned char*)x+0x48))->L, nbx);
                lg(qq);
            }
        }
        if (x->im == (void *)base) {
            char q[200]; char nb[80];
            US *nm = (US *)((unsigned char*)x + 0x58);
            unsigned k = 0;
            while (k < nm->L/2 && k < 60) { nb[k] = (char)nm->B[k]; k++; }
            nb[k] = 0;
            wsprintfA(q, "OURS base=%p flags=%08x len=%u full=%u name='%s'\r\n",
                      x->im, *(unsigned*)((unsigned char*)x+0x68), nm->L,
                      ((US*)((unsigned char*)x+0x48))->L, nb);
            lg(q);
            break;
        }
        x = x->f1; n++;
    }
    if (!x) lg("OURS tak jumpa dlm senarai\r\n");
    return TRUE;
}
