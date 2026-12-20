#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
static int tls_cb_ran = 0;
static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r) {
    char q[160];
    tls_cb_ran++;
    wsprintfA(q, "tl: callback reason=%u h=%p r=%p\r\n", reason, h, r); lg(q);
    if (reason == DLL_PROCESS_ATTACH) tls_cb_ran += 100;
}
__attribute__((section(".CRT$XLB"))) static PIMAGE_TLS_CALLBACK _tls_cb[] = { tls_cb, 0 };
static __thread int g_tls = 7;
static DWORD WINAPI worker(LPVOID p){ *(int*)p = 42; lg("tl: worker thread tls write\r\n"); return 0; }
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    g_tls = 123;
    {
        unsigned char *b = (unsigned char *)base;
        unsigned int lf = *(unsigned int *)(b + 0x3C);
        unsigned int trva = *(unsigned int *)(b + lf + 24 + 112 + 9*8);
        unsigned long long *dir = (unsigned long long *)(b + trva);
        unsigned long long *cbs = (unsigned long long *)dir[3];
        wsprintfA(q, "tl: cbaddr=%p mine=%p\r\n", cbs, (void*)tls_cb); lg(q);
        for (int z = 0; z < 8; z++) { wsprintfA(q, "tl:   [%d]=%p%s\r\n", z, (void*)cbs[z], cbs[z] ? "" : " (end)"); lg(q); if (!cbs[z]) break; }
        wsprintfA(q, "tl: &ran=%p &tls=%p\r\n", (void*)&tls_cb_ran, (void*)&g_tls); lg(q);
    }
    wsprintfA(q, "tl: cb_ran=%d tlsvar=%d\r\n", tls_cb_ran, g_tls); lg(q);
    HANDLE t = CreateThread(0,0,worker, &g_tls, 0, 0);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
    wsprintfA(q, "tl: after thread tlsvar=%d\r\n", g_tls); lg(q);
    return tls_cb_ran && g_tls == 123;
}
