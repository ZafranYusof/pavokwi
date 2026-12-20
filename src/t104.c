#include <windows.h>
/* static import of the ntdll API, so the IAT shim can see the call */
__declspec(dllimport) long NTAPI LdrFindEntryForAddress(void *addr, void **entry);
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
    /* Report facts, not pointers: the entry address differs per run. */
    void *ent = 0;
    long st = LdrFindEntryForAddress(base, &ent);
    int ent_valid = 0, base_match = 0;
    if (!st && ent) {
        /* DllBase is at offset 0x30 in LDR_DATA_TABLE_ENTRY on x64 */
        void *db = *(void **)((char *)ent + 0x30);
        base_match = (db == base);
        ent_valid = 1;
    }
    lg("q: self st=%08lx ent_valid=%d base_match=%d", (unsigned long)st, ent_valid, base_match);

    void *ent2 = 0;
    long st2 = LdrFindEntryForAddress((void *)&lg, &ent2);
    lg("q: self-by-code st=%08lx same_entry=%d", (unsigned long)st2, ent2 && ent2 == ent);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void *ent3 = 0;
    long st3 = LdrFindEntryForAddress(k32, &ent3);
    int k32_match = 0;
    if (!st3 && ent3) k32_match = (*(void **)((char *)ent3 + 0x30) == (void *)k32);
    lg("q: k32 st=%08lx base_match=%d", (unsigned long)st3, k32_match);
    return 1;
}
