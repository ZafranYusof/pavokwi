#include <windows.h>
static void lg(const char *fmt, ...)
{
    char b[400]; va_list a; va_start(a, fmt); int n = wvsprintfA(b, fmt, a); va_end(a);
    if (n <= 0) return;
    b[n] = 13; b[n + 1] = 10;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, b, n + 2, &w, 0); CloseHandle(f); }
}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    HMODULE h = 0;
    BOOL ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)base, &h);
    lg("ex: ok=%d h=%p base=%p last=%lu", ok, (void*)h, base, GetLastError());
    /* also try by name */
    char name[MAX_PATH] = {0};
    GetModuleFileNameA((HMODULE)base, name, MAX_PATH);
    lg("ex: filename='%s'", name);
    HMODULE hn = GetModuleHandleA(name);
    lg("ex: gmh_by_name=%p", (void*)hn);
    /* and what does the PEB list say */
    unsigned char *peb = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *head = *(unsigned char **)(ldr + 0x20);
    unsigned char *q = *(unsigned char **)head;
    int n = 0, found = 0;
    while (q != head && n < 400) {
        unsigned char *ent = q - 0x10;
        void *dllbase = *(void **)(ent + 0x30);
        if ((unsigned char *)dllbase <= (unsigned char *)base && (unsigned char *)base < (unsigned char *)dllbase + 0x800000) {
            found = 1;
            lg("ex: peb_entry base=%p matches", dllbase);
        }
        n++; q = *(unsigned char **)q;
    }
    lg("ex: peb_scanned=%d found=%d", n, found);
    return 1;
}
