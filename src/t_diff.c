/* t_diff.c - a payload that reports a canonical, comparable set of facts
   about the process it is running in.  Run it once loaded by the real loader
   (LoadLibrary) and once through the reflective stub, then diff the two logs:
   any line that differs is a place where the stub's emulation diverges from
   Windows.  Values are normalised (booleans, counts, relative sizes) so the
   comparison does not depend on addresses that legitimately differ. */
#include <windows.h>
#include <tlhelp32.h>

static void lg(const char *fmt, ...)
{
    char b[400]; va_list a; va_start(a, fmt); int n = wvsprintfA(b, fmt, a); va_end(a);
    if (n <= 0) return;
    b[n] = 13; b[n + 1] = 10;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, b, n + 2, &w, 0); CloseHandle(f); }
}

static int g_tls_counter;
__thread int g_tls_var = 7;

static DWORD WINAPI tls_thread(LPVOID p)
{
    g_tls_var = 99;
    g_tls_counter = g_tls_var;
    return 0;
}

static volatile long g_seh_caught;
static void *g_seh_resume;

static LONG CALLBACK seh_probe(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001234) {
        *(volatile long *)&g_seh_caught = 1;
        ep->ContextRecord->Rip = (DWORD64)g_seh_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int module_count(void)
{
    unsigned char *peb = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return -1;
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *h = *(unsigned char **)(ldr + 0x20);
    unsigned char *q = *(unsigned char **)h;
    int n = 0;
    while (q != h && n < 1000) { n++; q = *(unsigned char **)q; }
    return n;
}

__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    (void)e;

    /* identity */
    HMODULE by_addr = 0;
    BOOL ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCSTR)base, &by_addr);
    lg("id.gmh_from_addr=%d", ok && by_addr == (HMODULE)base);
    /* the loader knows us by our filename; the stub registers itself as pvk.dll */
    HMODULE by_name = GetModuleHandleA("pvk.dll");
    lg("info.gmh_by_pvk_name=%d", by_name != 0);
    lg("id.self_base_nonzero=%d", base != 0);

    /* loader visibility */
    /* KNOWN LIMIT: LdrFindEntryForAddress and GetProcAddress(self) need
       LdrpModuleBaseAddressIndex, which the stub cannot safely insert into
       (PVK_LINK is opt-in and corrupts a later LoadLibrary).  Recorded, known. */
    void *entry = 0;
    typedef NTSTATUS (WINAPI *pLF)(void *, void **);
    pLF lf = (pLF)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrFindEntryForAddress");
    NTSTATUS st = lf ? lf(base, &entry) : -1;
    lg("known.ldrfind_unsupported=%d", st != 0);
    lg("known.gpa_self_unsupported=%d", GetProcAddress((HMODULE)base, "PvkStart") == 0);

    /* imports: each IAT slot must point at the same code the loader would give */
    struct { const char *mod; const char *fn; void *got; } imps[] = {
        {"kernel32.dll", "VirtualAlloc", (void *)VirtualAlloc},
        {"kernel32.dll", "CreateFileA", (void *)CreateFileA},
        {"kernel32.dll", "HeapAlloc", (void *)HeapAlloc},
        {"kernel32.dll", "GetModuleHandleA", (void *)GetModuleHandleA},
        {"kernel32.dll", "CreateThread", (void *)CreateThread},
        {"kernel32.dll", "WaitForSingleObject", (void *)WaitForSingleObject},
    };
    for (unsigned i = 0; i < sizeof imps / sizeof imps[0]; i++) {
        HMODULE m = GetModuleHandleA(imps[i].mod);
        void *want = m ? GetProcAddress(m, imps[i].fn) : 0;
        lg("imp.%s.resolved=%d", imps[i].fn, imps[i].got != 0);
        lg("imp.%s.matches_loader=%d", imps[i].fn, imps[i].got == want);
    }

    /* TLS */
    HINSTANCE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *pTlsAlloc)(void);
    pTlsAlloc ta = (pTlsAlloc)GetProcAddress(k32, "TlsAlloc");
    DWORD idx = ta ? ta() : 0xFFFFFFFF;
    lg("tls.alloc_succeeded=%d", idx != 0xFFFFFFFF);
    if (idx != 0xFFFFFFFF) {
        BOOL set = TlsSetValue(idx, (LPVOID)0x1234);
        lg("tls.set_get_roundtrip=%d", set && TlsGetValue(idx) == (LPVOID)0x1234);
        TlsFree(idx);
    }
    lg("tls.static_var_initial=%d", g_tls_var == 7);
    HANDLE th = CreateThread(0, 0, tls_thread, 0, 0, 0);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    lg("tls.thread_saw_own_copy=%d", g_tls_counter == 99 && g_tls_var == 7);

    /* sections: every mapped region of our image must be MEM_IMAGE */
    MEMORY_BASIC_INFORMATION mb;
    unsigned char *b = (unsigned char *)base;
    int regions = 0, images = 0, committed = 0;
    unsigned char *p = b;
    while (regions < 64 && VirtualQuery(p, &mb, sizeof mb) && mb.AllocationBase == base) {
        regions++;
        if (mb.Type == MEM_IMAGE) images++;
        if (mb.State == MEM_COMMIT) committed++;
        p = (unsigned char *)mb.BaseAddress + mb.RegionSize;
    }
    lg("sec.regions=%d", regions);
    lg("sec.all_mem_image=%d", regions > 0 && images == regions);
    lg("sec.committed_gt_zero=%d", committed > 0);

    /* runtime services */
    void *hp = HeapAlloc(GetProcessHeap(), 0, 4096);
    lg("rt.heap_alloc=%d", hp != 0);
    if (hp) HeapFree(GetProcessHeap(), 0, hp);

    {   /* SEH via a vectored handler - portable to gcc */
        g_seh_caught = 0;
        PVOID vh = AddVectoredExceptionHandler(1, seh_probe);
        int raised = 0;
        if (vh) {
            g_seh_resume = &&seh_resume;
            RaiseException(0xE0001234, 0, 0, 0);
            raised = 1;
seh_resume:
            RemoveVectoredExceptionHandler(vh);
        }
        lg("rt.seh_raised=%d", raised);
        lg("rt.seh_caught=%d", g_seh_caught == 1);
    }

    lg("proc.module_count_gt_0=%d", module_count() > 0);

    char fn[MAX_PATH];
    GetTempPathA(MAX_PATH, fn);
    lstrcatA(fn, "pvk_diff_probe.txt");
    HANDLE fh = CreateFileA(fn, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (fh != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(fh, "x", 1, &w, 0); CloseHandle(fh); }
    lg("rt.file_write=%d", fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) DeleteFileA(fn);

    wsprintfA(q, "diff.done=1"); lg(q);
    return 1;
}
