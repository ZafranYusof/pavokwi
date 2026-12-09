#include <windows.h>
#include <string.h>

/* force a named .pdata section so the loader sees unwind data as a section */
__attribute__((section(".pdata"), used, noinline))
static void pvk_pdata_anchor(void) { __asm__ volatile("nop"); }
#include <psapi.h>
#include <stdarg.h>
#include <stdlib.h>
#include <winternl.h>
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;

static HANDLE f;
static void logp(const char *fm, ...)
{
    char b[420]; va_list a; va_start(a, fm);
    int n = wvsprintfA(b, fm, a); va_end(a);
    if (n > 0) { b[n] = 13; b[n+1] = 10; DWORD w; WriteFile(f, b, n+2, &w, 0); }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base, void *export_rva)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    logp("=== fasa 11: PEB module list ===");
    logp("our base        : %p", base);
    logp("export rva from stub = %x", (unsigned int)(uintptr_t)export_rva);
    {
        unsigned char *IT = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
        unsigned int n = IT ? *(unsigned int *)IT : 0;
        logp("IFTD n=%u", n);
        {   /* write the entry from here, then test immediately */
            unsigned int lfx = *(unsigned int *)((unsigned char *)base + 0x3C);
            unsigned int erx = *(unsigned int *)((unsigned char *)base + lfx + 24 + 112 + 24);
            unsigned int esx = *(unsigned int *)((unsigned char *)base + lfx + 24 + 112 + 28);
            unsigned int mxx = *(unsigned int *)(IT + 0x04);
            DWORD opx = 0;
            VirtualProtect(IT, 0x10 + 512*0x18, PAGE_READWRITE, &opx);
            unsigned char *enx = (unsigned char *)IT + 0x10 + n*0x18;
            *(void **)enx = (unsigned char *)base + erx;
            *(void **)(enx + 0x08) = base;
            *(unsigned int *)(enx + 0x10) = 0x23000;
            *(unsigned int *)(enx + 0x14) = esx;
            if (n < mxx) *(unsigned int *)IT = n + 1;
            __sync_synchronize();
            typedef void *(__stdcall *pPcx)(void *, void *);
            pPcx pcx = (pPcx)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
            void *ox = 0;
            void *rx = pcx ? pcx(base, &ox) : 0;
            logp("PAYLOAD-WRITE r=%p out=%p", rx, ox);
            {   HMODULE hg = 0;
                typedef unsigned char (__stdcall *pGx)(unsigned long, void *, HMODULE *);
                pGx gx = (pGx)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetModuleHandleExA");
                unsigned char okx = gx ? gx(0x4, (void *)base, &hg) : 0;
                logp("FINAL GMEX ok=%u got=%p", okx, (void*)hg);
                logp("FINAL GetModuleHandleA(pvk.dll) = %p", (void*)GetModuleHandleA("pvk.dll"));
                logp("FINAL GetProcAddress(base,PvkStart) = %p", (void*)GetProcAddress((HMODULE)base, "PvkStart"));
                {   /* resolve by hand through the export dir the stub captured pre-wipe */
                    typedef void *(__stdcall *pER)(void);
                    pER er = (pER)GetProcAddress(GetModuleHandleA("pvk.dll"), "pvk_export_rva");
                    if (!er) { HMODULE a=0; typedef unsigned char(__stdcall *pG)(unsigned long,void*,HMODULE*);
                        pG g2=(pG)GetProcAddress(GetModuleHandleA("kernel32.dll"),"GetModuleHandleExA");
                        g2(4,(void*)base,&a); (void)a; }
                    logp("er resolve %p", (void*)er);
                    {   unsigned int er2 = (unsigned int)(uintptr_t)export_rva;
                        if (er2) {
                            unsigned char *pb2 = (unsigned char *)base;
                            unsigned char *ed = pb2 + er2;
                            unsigned int nfn = *(unsigned int *)(ed + 24);
                            unsigned int nof = *(unsigned int *)(ed + 0x1C);   /* EAT */
                            unsigned int naf = *(unsigned int *)(ed + 0x20);   /* name RVAs */
                            unsigned int orf = *(unsigned int *)(ed + 0x24);   /* ordinals */
                            logp("EXPH nfunc=%u eat=%x names=%x ords=%x", nfn, nof, naf, orf);
                            for (unsigned int k = 0; k < nfn && k < 4; k++) {
                                logp("  raw k=%u nameRVA=%x", k, *(unsigned int *)(pb2 + naf + 4*k));
                                char *nm = (char *)pb2 + *(unsigned int *)(pb2 + naf + 4*k);
                                unsigned int frva = *(unsigned int *)(pb2 + nof + 4*(*(unsigned short *)(pb2 + orf + 2*k)));
                                void *fn = pb2 + frva;
                                logp("  EXPH[%u] '%s' rva=%x fn=%p", k, nm, frva, fn);
                                if (!strcmp(nm, "pvk_self_base")) {
                                    logp("  EXPH CALL -> %p", ((void*(__stdcall*)(void))fn)());
                                }

                            }
                        }
                    }
                }
                {   /* rebuild a header pointing at the captured export dir, then resolve */
                    unsigned char *hdr = (unsigned char *)VirtualAlloc(0, 0x2000, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
                    unsigned char *src2 = (unsigned char *)base;
                    memcpy(hdr, src2, 0x400);
                    if (hdr[0] == 'M' && hdr[1] == 'Z') {
                        unsigned int lfx = *(unsigned int *)(hdr + 0x3C);
                        unsigned int erx = *(unsigned int *)(hdr + lfx + 24 + 112 + 0);
                        logp("hdr copy e_lfanew=%x exportrva=%x", lfx, erx);
                    }
                }
                {   HMODULE arr[512]; DWORD need = 0;
                    BOOL e = EnumProcessModules(GetCurrentProcess(), arr, sizeof arr, &need);
                    DWORD cnt = need / sizeof(HMODULE); int found = 0;
                    for (DWORD k = 0; k < cnt && k < 512; k++) if (arr[k] == (HMODULE)base) found = 1;
                    logp("FINAL EnumProcessModules ok=%d n=%lu self_found=%d", e, cnt, found);
                }
                logp("FINAL GetProcAddress(pvk.dll,PvkStart) = %p", (void*)GetProcAddress(GetModuleHandleA("pvk.dll"), "PvkStart"));
            }
        }
        {
            MEMORY_BASIC_INFORMATION mb;
            VirtualQuery(base, &mb, sizeof mb);
            logp("SELFQ type=%lx prot=%lx state=%lx alloc=%p", mb.Type, mb.Protect, mb.State, mb.AllocationBase);
        }
        for (unsigned int i = 0; i < n && i < 16; i++) {
            uintptr_t bb; memcpy(&bb, IT + 0x10 + i*0x18 + 0x08, 8);
            unsigned int s2; memcpy(&s2, IT + 0x10 + i*0x18 + 0x10, 4);
            logp("  I%d %p %x", i, (void*)bb, s2);
        }
    }

    /* 1. walk the loader list by hand */
    unsigned char *peb; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    int found = 0, listed = 0;
    for (LIST_ENTRY *p2 = head->Flink; p2 != head && listed < 400; p2 = p2->Flink, listed++) {
        unsigned char *e0 = (unsigned char *)p2;
        if (listed == 0) {
            logp("  slot0 ent=%p", e0);
            for (int q = 0; q < 0x60; q += 8) logp("    +%02x = %016llx", q, *(unsigned long long *)(e0 + q));
        }
        if (*(void **)(e0 + 0x30) == base) {
            found = 1;
            USTR *bn = (USTR *)(e0 + 0x58);
            logp("  FOUND slot %d namelen %u", listed, bn->Length);
            break;
        }
    }
    logp("manual walk     : %s (%d entries)", found ? "PRESENT" : "absent", listed);

    /* 2. does the API agree? */
    HMODULE mods[256]; DWORD need = 0;
    if (EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need)) {
        int api = 0;
        DWORD cnt = need / sizeof(HMODULE);
        for (DWORD i = 0; i < cnt && i < 256; i++) if ((void *)mods[i] == base) api++;
        logp("EnumProcessModules: %s (%lu modules)", api ? "PRESENT" : "absent", cnt);
        found = found && api;
    } else {
        logp("EnumProcessModules failed %lu", GetLastError());
    }

    /* 3. GetModuleHandle on our fake name must resolve to the base */
    HMODULE h = GetModuleHandleA("pvk.dll");
    logp("GetModuleHandle : %p (want %p)", (void *)h, base);

    /* compare our hash model against a module Windows itself indexed */
    unsigned char *peb2; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb2));
    unsigned char *ldr2 = *(unsigned char **)(peb2 + 0x18);
    unsigned char *root2 = *(unsigned char **)(ldr2 + 0x28);
    logp("root %p", (void*)root2);
    {
        /* read Flags (+0x68) from a real entry in InLoadOrder for comparison */
        unsigned char *ld=*(unsigned char**)(peb2+0x18);
        unsigned char *lst=*(unsigned char**)(ld+0x10);
        for (int k=0;k<6 && lst;k++) {
            unsigned char *en=(unsigned char*)lst-0x0;
            logp("realk %d flags=%08x dll=%p", k, *(unsigned int*)(en+0x68), *(void**)(en+0x30));
            lst=*(unsigned char**)lst;
            if (lst==*(unsigned char**)(ld+0x10)) break;
        }
    }
    for (int q = 0; q < 0x38; q += 8) {
        unsigned long long v = *(unsigned long long *)(root2+q);
        logp("  r+%02x %08x%08x", q, (unsigned)(v >> 32), (unsigned)v);
    }
    HMODULE gx = 0;
HMODULE gb = 0;
MEMORY_BASIC_INFORMATION mb0;
logp("VirtualQuery %d type %lx", VirtualQuery(base, &mb0, sizeof mb0), mb0.Type);
if (GetModuleHandleExA(0, (LPCSTR)base, &gb)) logp("GetModuleHandleEx(BASE): %p", (void*)gb);
else logp("GetModuleHandleEx(BASE) failed %lu", GetLastError());
if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)base, &gx))
    logp("GetModuleHandleEx(FROM_ADDRESS): %p", (void*)gx);
else
    logp("GetModuleHandleEx failed %lu", GetLastError());
    {
        unsigned char *IT = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
        unsigned int n = IT ? *(unsigned int *)IT : 0;
        logp("selfcheck count=%u", n);
        for (unsigned int i = 0; i < n && i < 6; i++) {
            void *ib = *(void **)(IT + 0x10 + i*0x18 + 0x08);
            unsigned int sz = *(unsigned int *)(IT + 0x10 + i*0x18 + 0x10);
            logp("  sc%d base=%p size=%x", i, ib, sz);
        }
    }
{
    int st2 = 0;
    HMODULE h1 = GetModuleHandleA("pvk.dll");
    HMODULE h2 = GetModuleHandleW(L"pvk.dll");
    logp("getpvk A=%p W=%p err=%lu", (void*)h1, (void*)h2, GetLastError());
HMODULE h3 = 0;
if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN, (LPCSTR)base, &h3))
    logp("FROM_ADDRESS+PIN -> %p", (void*)h3);
else logp("FROM_ADDRESS+PIN fail %lu", GetLastError());
    (void)st2;
}
{
    unsigned char *rr = *(unsigned char **)(*(unsigned char **)(peb2+0x18) + 0x28);
    unsigned long long want = (unsigned long long)GetModuleHandleA("ntdll.dll");
    unsigned char *cur = rr; int hits = 0;
    for (int i=0;i<64 && cur;i++) {
        unsigned long long k = *(unsigned long long*)(cur+0x28);
        void *d = *(void**)(cur+0x20);
        if (d == (void*)want) { logp("FOUND ntdll in tree depth %d key=%08x%08x", i,(unsigned)(k>>32),(unsigned)k); hits=1; break; }
        cur = (k > want) ? *(unsigned char**)(cur+0x10) : *(unsigned char**)(cur+0x08);
    }
    logp("tree has ntdll: %d (wantbase %p)", hits, (void*)want);
}
{
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    unsigned char *slot = *(unsigned char **)(*(unsigned char **)(peb2+0x18) + 0x28);
    unsigned char *n = slot;
    for (int d=0; d<3 && n; d++) {
        for (int q=0xC0; q<0x100; q+=8) {
            unsigned long long v = *(unsigned long long*)(n+q);
            logp("n%d +%02x %08x%08x", d, q, (unsigned)(v>>32), (unsigned)v);
        }
        /* find our own module's DllBase somewhere in this node */
        n = *(unsigned char**)(n+0x08);
    }
    logp("ntdll base %p slot %p", (void*)nt, (void*)slot);
}
{
    typedef void *(__stdcall *pPc)(void *, void **);
    HMODULE nt2 = GetModuleHandleA("ntdll.dll");
    pPc pc = (pPc)GetProcAddress(nt2, "RtlPcToFileHeader");
    void *out2 = 0;
    void *res2 = pc ? pc(base, &out2) : 0;
    logp("RtlPcToFileHeader %p -> base %p", res2, out2);
    {
        HMODULE hw = LoadLibraryA("winhttp.dll");
        void *o4 = 0;
        void *r4 = pc ? pc((void*)hw, &o4) : 0;
        logp("baseline: freshly loaded winhttp %p -> %p", (void*)hw, o4);
        /* dump the real winhttp entry so we can copy its exact shape */
        unsigned char *X = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
        unsigned int c3 = X ? *(unsigned int *)(X + 0x08) : 0;
        for (unsigned int i = 0; i < c3; i++) {
            unsigned char *en = X + 0x10 + i*0x10;
            if (*(void**)(en + 0x08) == (void*)hw) {
                unsigned int *w = (unsigned int*)en;
                logp("winhttp entry idx %u: %08x %08x %08x %08x", i, w[0], w[1], w[2], w[3]);
                logp("  count now %u", c3);
            }
        }
        (void)r4;
        {
            /* control 2: map a fresh module and DON'T rely on the IFT dump */
            HMODULE h2 = LoadLibraryA("d3d12.dll");
            void *o5 = 0;
            void *r5 = pc ? pc((void*)h2, &o5) : 0;
            logp("ctrl2 d3d12 %p -> %p", (void*)h2, o5);
            (void)r5;
            void *o6 = 0;
            void *r6 = pc ? pc((void*)base, &o6) : 0;
            logp("ctrl2 ours -> %p (again)", o6);
            (void)r6;
        }
        {
            unsigned char *T = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
            unsigned int cn = T ? *(unsigned int *)(T + 0x08) : 0;
            logp("hw=%p  dumping %u begins", (void*)hw, cn);
            for (unsigned int i = 0; i < cn && i < 34; i++) {
                void *b2v = *(void **)(T + 0x10 + i*0x10);
                logp("  b%d %p %s", i, b2v, (b2v == (void*)hw) ? "<<< WINHTTP" : "");
            }
        }
        /* maybe the real table is a different symbol: probe known names */
        const char *names[] = {"KiUserInvertedFunctionTable","RtlpIftTable","IftTable",0};
        for (int q = 0; names[q]; q++) {
            void *sym = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), names[q]);
            logp("sym %s = %p", names[q], sym);
            if (q == 0) {
                /* our entry's HashLinks must be self-initialised before use */
                unsigned char *ld3 = *(unsigned char **)(peb2 + 0x18);
                unsigned char *E = *(unsigned char **)(ld3 + 0x10);
                logp("self entry %p dll=%p", (void*)E, E ? *(void**)(E+0x30) : 0);
                /* control: ntdll's own entry */
                {
                    unsigned char *ld4 = *(unsigned char **)(peb2 + 0x18);
                    unsigned char *p0 = *(unsigned char **)(ld4 + 0x10);
                    unsigned char *c1 = *(unsigned char **)p0;
                    for (int k = 0; k < 6; k++) {
                        void *d = *(void **)(c1 + 0x30);
                        if (d == (void *)GetModuleHandleA("ntdll.dll")) {
                            logp("ctrl ntdll entry %p", (void*)c1);
                            for (int q = 0x60; q < 0xA0; q += 8) {
                                void *v = *(void **)(c1 + q);
                                if ((uintptr_t)v > 0x10000) logp("   c+%02x = %p", q, v);
                            }
                            {
                                /* derive table base: bucket - idx*16, idx from hash%32 */
                                unsigned int hh = *(unsigned int *)(c1 + 0x80);
                                unsigned int idx = hh & 31;
                                unsigned char *bucket = *(unsigned char **)(c1 + 0x70);
                                void *tbl = bucket - idx * 16;
                                logp("ctrld: hash=%08x idx=%u bucket=%p tbl=%p", hh, idx, bucket, tbl);
                                /* validate: other buckets should look sane */
                                for (int z = 0; z < 3; z++) {
                                    unsigned char *bk = (unsigned char *)tbl + z*16;
                                    logp("   bucket %d %p -> %p", z, bk, *(void**)bk);
                                }
                            }
                            break;
                        }
                        c1 = *(unsigned char **)c1;
                    }
                }
                if (E) {
                    /* HashLinks of a live entry points into LdrpHashTable; the
                       array base = link - bucket*16 for the matching bucket */
                    for (int q = 0x68; q < 0xB0; q += 8) {
                        unsigned long long v = *(unsigned long long *)(E + q);
                        if ((v & 0xFFFF000000000000ULL) == 0x0000000000000000ULL) continue;
                        if (v > 0x10000) logp("  +%02x = %p", q, (void *)(uintptr_t)v);
                    }
                }
            }
            if (sym) {
                unsigned long long d0 = *(unsigned long long *)sym;
                unsigned int cn = *(unsigned int *)((unsigned char*)sym + 0x08);
                logp("   deref %08x%08x count@+8 %u", (unsigned)(d0>>32),(unsigned)d0, cn);
            }
        }
    }
}
{
    HMODULE nt3 = GetModuleHandleA("ntdll.dll");
    void *ift = (void *)GetProcAddress(nt3, "KiUserInvertedFunctionTable");
    if (ift) {
        for (int q = 0; q < 0x20; q += 8) {
            unsigned long long v = *(unsigned long long *)((unsigned char*)ift + q);
            logp("ifth +%02x %08x%08x", q, (unsigned)(v>>32), (unsigned)v);
        }
    }
    logp("IFT sym %p", ift);
    {
        typedef void *(__stdcall *pPc3)(void *, void *);
        pPc3 pf3 = (pPc3)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
        void *outp3 = 0;
        void *r3 = pf3 ? pf3((void *)(uintptr_t)0x6DE90000, &outp3) : 0;
        logp("PCTEST r=%p out=%p", r3, outp3);
        void *outp4 = 0;
        void *r4b = pf3 ? pf3((void *)(uintptr_t)0x6DE98000, &outp4) : 0;
        logp("PCTEST2 r=%p out=%p", r4b, outp4);
        {   /* scan across our image: only the exact base being found = kernel fallback */
            typedef void *(__stdcall *pLFE)(void *, unsigned long long *);
            pLFE lfe = (pLFE)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlLookupFunctionEntry");
            unsigned long long ibs = 0;
            void *rfe = lfe ? lfe((void *)(uintptr_t)0x6DE95000ULL, &ibs) : 0;
            logp("LFETEST rf=%p imgbase=%p", rfe, (void*)(uintptr_t)ibs);
            int hits = 0, first = -1;
            for (int off = 0; off < 0x40; off++) {
                void *o5 = 0;
                void *rr = pf3 ? pf3((void *)(uintptr_t)((uintptr_t)base + off), &o5) : 0;
                if (rr) { hits++; if (first < 0) first = off; }
            }
            logp("SCAN hits=%d first=%d", hits, first);
            if (hits == 0) {
                /* rewrite the entry from INSIDE the payload and re-test */
                unsigned char *IT2 = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
                unsigned int nn2 = *(unsigned int *)IT2, mxx = *(unsigned int *)(IT2 + 0x04);
                DWORD op2 = 0;
                VirtualProtect(IT2, 0x10 + 512*0x18, PAGE_READWRITE, &op2);
                unsigned char *en2 = (unsigned char *)IT2 + 0x10 + nn2*0x18;
                unsigned int lf2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + 0x3C);
                unsigned int er2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + lf2 + 24 + 112 + 24);
                unsigned int es2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + lf2 + 24 + 112 + 28);
                *(void **)en2 = (void *)((uintptr_t)base + er2);
                *(void **)(en2 + 0x08) = (void *)(uintptr_t)base;
                *(unsigned int *)(en2 + 0x10) = 0x23000;
                *(unsigned int *)(en2 + 0x14) = es2;
                if (nn2 < mxx) *(unsigned int *)IT2 = nn2 + 1;
                __sync_synchronize();
                void *o6 = 0;
                void *r6 = pf3 ? pf3((void *)(uintptr_t)base, &o6) : 0;
                logp("REWRITE from payload n=%u -> r=%p", nn2, r6);
            }
        }
        {
            HMODULE nn = GetModuleHandleA("ntdll.dll");
            unsigned char st = *(unsigned char *)((unsigned char *)nn + 0x16D198);
            logp("LdrInitState=%u", st);
        }
        {   /* direct table lookup - the same primitive the API uses */
            typedef void *(__stdcall *pLT)(void *, unsigned long *, unsigned long *);
            pLT lt = (pLT)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlLookupFunctionTable");
            unsigned long cnt = 0, sz = 0;
            unsigned char *b9 = (unsigned char *)(uintptr_t)base;
            void *tbl = lt ? lt((void *)(uintptr_t)base, &cnt, &sz) : 0;
            logp("LTTEST base tbl=%p cnt=%lu sz=%lu", tbl, cnt, sz);
            unsigned long c2 = 0, s2 = 0;
            void *t2 = lt ? lt(b9 + 0x1500, &c2, &s2) : 0;
            logp("LTTEST mid  tbl=%p cnt=%lu sz=%lu", t2, c2, s2);
            /* also check ntdll works through this same API */
            unsigned long c3 = 0, s3 = 0;
            HMODULE nt9 = GetModuleHandleA("ntdll.dll");
            void *t3 = lt ? lt((void *)nt9, &c3, &s3) : 0;
            logp("LTTEST ntdll tbl=%p cnt=%lu sz=%lu", t3, c3, s3);
            {   /* dump both entries side by side to compare every field */
                unsigned char *IT9 = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
                unsigned int n9 = IT9 ? *(unsigned int *)IT9 : 0;
                for (unsigned int i = 0; i < n9; i++) {
                    uintptr_t bb; memcpy(&bb, IT9 + 0x10 + i*0x18 + 0x08, 8);
                    if (bb == (uintptr_t)base || bb == (uintptr_t)nt9) {
                        unsigned int f0, f0b, f10, f14;
                        memcpy(&f0, IT9 + 0x10 + i*0x18 + 0x00, 4);
                        memcpy(&f0b, IT9 + 0x10 + i*0x18 + 0x04, 4);
                        memcpy(&f10, IT9 + 0x10 + i*0x18 + 0x10, 4);
                        memcpy(&f14, IT9 + 0x10 + i*0x18 + 0x14, 4);
                        logp("ENT %p idx%u f0=%x%08x f10=%x f14=%x", (void*)bb, i, f0b, f0, f10, f14);
                    }
                }
            }
        }
        {   /* the real thing, now that the IFT is correct */
            typedef unsigned char (__stdcall *pG9)(unsigned long, void *, HMODULE *);
            pG9 g9 = (pG9)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetModuleHandleExA");
            HMODULE got = 0;
            unsigned char ok9 = g9 ? g9(0x4, (void *)(uintptr_t)(uintptr_t)base, &got) : 0;
            HMODULE got2 = 0;
            unsigned char okB = g9 ? g9(0x4, (void *)(uintptr_t)&got, &got2) : 0;
            logp("GMEX plain ok=%u got=%p | okB=%u", ok9, (void*)got, okB);
            logp("GMEX FROM_ADDRESS+PIN ok=%u got=%p", ok9, (void*)got);
            logp("GetModuleHandleW by name = %p", (void*)GetModuleHandleA("pvk.dll"));
        }
    }
    logp("IFT sym %p", ift);
    {
        typedef void *(__stdcall *pPc3)(void *, void *);
        pPc3 pf3 = (pPc3)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
        void *outp3 = 0;
        void *r3 = pf3 ? pf3((void *)(uintptr_t)0x6DE90000, &outp3) : 0;
        logp("PCTEST r=%p out=%p", r3, outp3);
        void *outp4 = 0;
        void *r4b = pf3 ? pf3((void *)(uintptr_t)0x6DE98000, &outp4) : 0;
        logp("PCTEST2 r=%p out=%p", r4b, outp4);
        {   /* scan across our image: only the exact base being found = kernel fallback */
            typedef void *(__stdcall *pLFE)(void *, unsigned long long *);
            pLFE lfe = (pLFE)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlLookupFunctionEntry");
            unsigned long long ibs = 0;
            void *rfe = lfe ? lfe((void *)(uintptr_t)0x6DE95000ULL, &ibs) : 0;
            logp("LFETEST rf=%p imgbase=%p", rfe, (void*)(uintptr_t)ibs);
            int hits = 0, first = -1;
            for (int off = 0; off < 0x40; off++) {
                void *o5 = 0;
                void *rr = pf3 ? pf3((void *)(uintptr_t)((uintptr_t)base + off), &o5) : 0;
                if (rr) { hits++; if (first < 0) first = off; }
            }
            logp("SCAN hits=%d first=%d", hits, first);
            if (hits == 0) {
                /* rewrite the entry from INSIDE the payload and re-test */
                unsigned char *IT2 = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
                unsigned int nn2 = *(unsigned int *)IT2, mxx = *(unsigned int *)(IT2 + 0x04);
                DWORD op2 = 0;
                VirtualProtect(IT2, 0x10 + 512*0x18, PAGE_READWRITE, &op2);
                unsigned char *en2 = (unsigned char *)IT2 + 0x10 + nn2*0x18;
                unsigned int lf2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + 0x3C);
                unsigned int er2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + lf2 + 24 + 112 + 24);
                unsigned int es2 = *(unsigned int *)((unsigned char *)(uintptr_t)base + lf2 + 24 + 112 + 28);
                *(void **)en2 = (void *)((uintptr_t)base + er2);
                *(void **)(en2 + 0x08) = (void *)(uintptr_t)base;
                *(unsigned int *)(en2 + 0x10) = 0x23000;
                *(unsigned int *)(en2 + 0x14) = es2;
                if (nn2 < mxx) *(unsigned int *)IT2 = nn2 + 1;
                __sync_synchronize();
                void *o6 = 0;
                void *r6 = pf3 ? pf3((void *)(uintptr_t)base, &o6) : 0;
                logp("REWRITE from payload n=%u -> r=%p", nn2, r6);
            }
        }
        {
            HMODULE nn = GetModuleHandleA("ntdll.dll");
            unsigned char st = *(unsigned char *)((unsigned char *)nn + 0x16D198);
            logp("LdrInitState=%u", st);
        }
        {   /* direct table lookup - the same primitive the API uses */
            typedef void *(__stdcall *pLT)(void *, unsigned long *, unsigned long *);
            pLT lt = (pLT)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlLookupFunctionTable");
            unsigned long cnt = 0, sz = 0;
            unsigned char *b9 = (unsigned char *)(uintptr_t)base;
            void *tbl = lt ? lt((void *)(uintptr_t)base, &cnt, &sz) : 0;
            logp("LTTEST base tbl=%p cnt=%lu sz=%lu", tbl, cnt, sz);
            unsigned long c2 = 0, s2 = 0;
            void *t2 = lt ? lt(b9 + 0x1500, &c2, &s2) : 0;
            logp("LTTEST mid  tbl=%p cnt=%lu sz=%lu", t2, c2, s2);
            /* also check ntdll works through this same API */
            unsigned long c3 = 0, s3 = 0;
            HMODULE nt9 = GetModuleHandleA("ntdll.dll");
            void *t3 = lt ? lt((void *)nt9, &c3, &s3) : 0;
            logp("LTTEST ntdll tbl=%p cnt=%lu sz=%lu", t3, c3, s3);
            {   /* dump both entries side by side to compare every field */
                unsigned char *IT9 = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
                unsigned int n9 = IT9 ? *(unsigned int *)IT9 : 0;
                for (unsigned int i = 0; i < n9; i++) {
                    uintptr_t bb; memcpy(&bb, IT9 + 0x10 + i*0x18 + 0x08, 8);
                    if (bb == (uintptr_t)base || bb == (uintptr_t)nt9) {
                        unsigned int f0, f0b, f10, f14;
                        memcpy(&f0, IT9 + 0x10 + i*0x18 + 0x00, 4);
                        memcpy(&f0b, IT9 + 0x10 + i*0x18 + 0x04, 4);
                        memcpy(&f10, IT9 + 0x10 + i*0x18 + 0x10, 4);
                        memcpy(&f14, IT9 + 0x10 + i*0x18 + 0x14, 4);
                        logp("ENT %p idx%u f0=%x%08x f10=%x f14=%x", (void*)bb, i, f0b, f0, f10, f14);
                    }
                }
            }
        }
        {   /* the real thing, now that the IFT is correct */
            typedef unsigned char (__stdcall *pG9)(unsigned long, void *, HMODULE *);
            pG9 g9 = (pG9)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetModuleHandleExA");
            HMODULE got = 0;
            unsigned char ok9 = g9 ? g9(0x4, (void *)(uintptr_t)(uintptr_t)base, &got) : 0;
            HMODULE got2 = 0;
            unsigned char okB = g9 ? g9(0x4, (void *)(uintptr_t)&got, &got2) : 0;
            logp("GMEX plain ok=%u got=%p | okB=%u", ok9, (void*)got, okB);
            logp("GMEX FROM_ADDRESS+PIN ok=%u got=%p", ok9, (void*)got);
            logp("GetModuleHandleW by name = %p", (void*)GetModuleHandleA("pvk.dll"));
        }
    }
    {
        /* direct: our own export table, by hand */
        unsigned char *pb = (unsigned char *)base;
        unsigned int lw = *(unsigned int *)(pb + 0x3C);
        unsigned int er = *(unsigned int *)(pb + lw + 24 + 112);
        unsigned int esz = *(unsigned int *)(pb + lw + 24 + 116);
        logp("EXPDIR rva=%x size=%x", er, esz);
        if (er && esz) {
            unsigned char *ed = pb + er;
            unsigned int nfn = *(unsigned int *)(ed + 24);
            unsigned int aof = *(unsigned int *)(ed + 32);
            logp("EXPDIR nfunc=%u aof=%x", nfn, aof);
            for (unsigned int k = 0; k < nfn && k < 20; k++) {
                unsigned int nof = *(unsigned int *)(ed + 32);
                unsigned int naf = *(unsigned int *)(ed + 40);
                char *nm = (char *)pb + *(unsigned int *)(pb + naf + 4*k);
                unsigned short *o = (unsigned short *)(pb + nof + 2*k);
                void *fn = pb + *(unsigned int *)(ed + 36) + *o;
                logp("  EXP[%u] '%s' -> %p", k, nm, fn);
                if (!strcmp(nm, "pvk_self_base")) {
                    typedef void *(__stdcall *pSB)(void);
                    typedef unsigned int (__stdcall *pSS)(void);
                    logp("  CALL base -> %p", ((pSB)fn)());
                }
                if (!strcmp(nm, "pvk_self_size")) {
                    typedef unsigned int (__stdcall *pSS)(void);
                    logp("  CALL size -> %x", ((pSS)fn)());
                }
            }
        }
    }
    {
        unsigned char *IT = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
        unsigned int cI = IT ? *(unsigned int *)(IT) : 0;
        logp("IFT now count=%u", cI);
        for (unsigned int i = 0; i < cI; i++) {
            void *b = *(void **)(IT + 0x10 + i*0x18 + 0x08);
            if ((uintptr_t)b == 0x6DE90000) logp("  OUR ENTRY STILL AT idx %u", i);
        }
        void *R = 0;
        typedef void *(__stdcall *pPc2)(void *, void *);
        pPc2 pcf2 = (pPc2)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
        void *rX2 = pcf2 ? pcf2((void*)(uintptr_t)0x6DE90000, &R) : 0;
        logp("pc before anything %p", R);
    }
    {
        void *ntb = (void *)GetModuleHandleA("ntdll.dll");
        void *fn = (void *)GetProcAddress((HMODULE)ntb, "LdrpFindLoadedDllByName");
        logp("LdrpFindLoadedDllByName %p rva=%x ntdll %p", fn, fn ? (unsigned)((uintptr_t)fn - (uintptr_t)ntb) : 0, ntb);
        void *f2 = (void *)GetProcAddress((HMODULE)ntb, "LdrGetDllHandle");
        logp("LdrGetDllHandle %p rva=%x", f2, f2 ? (unsigned)((uintptr_t)f2 - (uintptr_t)ntb) : 0);
    }
    {
        typedef long (__stdcall *pHash)(void *, unsigned char, unsigned long, unsigned long *);
        pHash hf = (pHash)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlHashUnicodeString");
        logp("RtlHashUnicodeString %p", (void*)hf);
        if (hf) {
            WCHAR nm[] = L"ntdll.dll";
            struct { unsigned short L, M; WCHAR *B; } us;
            us.L = 18; us.M = 20; us.B = nm;
            unsigned long outh = 0;
            long st = hf(&us, 1, 0, &outh);
            logp("st=%lx hash=%08lx", st, outh);
            WCHAR nm2[] = L"pvk.dll";
            us.L = 14; us.B = nm2;
            unsigned long o2 = 0;
            long s2b = hf(&us, 1, 0, &o2);
            logp("st2=%lx ourhash=%08lx idx=%lu", s2b, o2, o2 & 31);
        }
    }
    {
        HMODULE hn = GetModuleHandleA("ntdll.dll");
        logp("sanity GetModuleHandle(ntdll) = %p", (void*)hn);
        /* does GetModuleHandle find a DIFFERENT name for the same bucket shape? */
        HMODULE k2 = GetModuleHandleA("kernel32.dll");
        logp("sanity kernel32 = %p", (void*)k2);
        logp("getmod G97.exe = %p", (void*)GetModuleHandleA("G97.exe"));
        logp("getmod G97 = %p", (void*)GetModuleHandleA("G97"));
        logp("getmod pvk.dll = %p", (void*)GetModuleHandleA("pvk.dll"));
        {
            /* is our entry really in its bucket, and with which hash? */
            unsigned char *ld6 = *(unsigned char **)(peb2 + 0x18);
            unsigned char *p6 = *(unsigned char **)(ld6 + 0x10);
            unsigned char *E6 = *(unsigned char **)(ld6 + 0x10);
            E6 = *(unsigned char **)p6;
            void *h70 = *(void **)(E6 + 0x70);
            logp("E6=%p +70=%p +80=%08x", (void*)E6, h70, *(unsigned int*)(E6 + 0x80));
            unsigned char *bk = *(unsigned char **)h70;
            logp("bucket first %p (E6 %p)", (void*)bk, (void*)E6);
            int steps = 0;
            while (bk && steps < 42) {
                unsigned char *e2 = (unsigned char *)bk - 0x70;
                if (e2 == E6) break;
                bk = *(unsigned char **)bk;
                steps++;
            }
            logp("found self after %d links", steps);
            logp("probe E6=%p dll=%p +68=%08x +80=%08x", (void*)E6, *(void**)(E6+0x30), *(unsigned*)(E6+0x68), *(unsigned*)(E6+0x80));
            {   /* walk to the entry whose DllBase is ours */
                unsigned char *w2 = *(unsigned char **)(ld6 + 0x10);
                int n7 = 0;
                while (w2 && n7 < 60) {
                    void *d7 = *(void **)(w2 + 0x30);
                    if ((uintptr_t)d7 == 0x6E730000 || (uintptr_t)d7 == 0x6E700000) {
                        logp("OURS real e=%p +68=%08x +80=%08x", (void*)w2, *(unsigned*)(w2+0x68), *(unsigned*)(w2+0x80));
                        break;
                    }
                    w2 = *(unsigned char **)w2; n7++;
                }
            }
            void *oX = 0;
            typedef void *(__stdcall *pPc)(void *, void *);
            pPc pcf = (pPc)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
            void *rX = pcf ? pcf((void*)(uintptr_t)0x6E730000, &oX) : 0;
            logp("pc(base) -> %p out %p", rX, oX);
            /* does LdrGetDllHandle find a NEWLY loaded module by name? ctrl */
            typedef long (__stdcall *pGdh)(void *, unsigned long *, void *, void *, void **);
            pGdh gdh = (pGdh)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrGetDllHandle");
            WCHAR nw[] = L"d3d12.dll";
            struct { unsigned short L, M; WCHAR *B; } us2;
            us2.L = 18; us2.M = 20; us2.B = nw;
            void *outp = 0;
            unsigned long dc = 0; long st3 = gdh ? gdh(0, 0, &us2, &dc, &outp) : -1;
            logp("LdrGetDllHandle(d3d12) st=%lx out=%p", st3, outp);
            WCHAR nw2[] = L"pvk.dll";
            us2.L = 14; us2.B = nw2;
            void *o9 = 0;
            unsigned long dc2 = 0; long st4 = gdh ? gdh(0, 0, &us2, &dc2, &o9) : -1;
            logp("LdrGetDllHandle(ours) st=%lx out=%p", st4, o9);
            WCHAR nw3[] = L"ntdll.dll";
            us2.L = 18; us2.B = nw3;
            void *oA = 0;
            unsigned long dc3 = 0;
            long st5 = gdh ? gdh(0, 0, &us2, &dc3, &oA) : -1;
            logp("LdrGetDllHandle(ntdll) st=%lx out=%p", st5, oA);
            WCHAR nf[] = L"\\pvk\\pvk.dll";
            us2.L = 24; us2.B = nf; void *oF = 0; unsigned long dF = 0;
            long stF = gdh ? gdh(0, 0, &us2, &dF, &oF) : -1;
            logp("LdrGetDllHandle(fullpath) st=%lx out=%p", stF, oF);
            logp("getmod fullpath = %p", (void*)GetModuleHandleA("\\pvk\\pvk.dll"));
            {   /* follow Flink until sentinel or 60 hops */
                unsigned char *w = *(unsigned char **)(ld6 + 0x10);
                unsigned char *sent = ld6 + 0x10;
                int hop = 0; int ours = -1;
                while (w && hop < 60) {
                    if (w == sent) break;
                    if ((uintptr_t)*(void**)(w + 0x30) == (uintptr_t)base) ours = hop;
                    w = *(unsigned char **)w; hop++;
                }
                logp("chain hops=%d terminated=%d ours_at=%d", hop, w == sent, ours);
            }
            {   /* do the hash lookup OURSELVES and see what is really there */
                unsigned char *T = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserInvertedFunctionTable");
                (void)T;
                unsigned char *ldA = *(unsigned char **)(peb2 + 0x18);
                unsigned char *pA = *(unsigned char **)(ldA + 0x10);
                /* derive table from ntdll entry */
                unsigned char *cA = *(unsigned char **)pA; void *tblA = 0;
                for (int k = 0; k < 12 && cA; k++) {
                    if (*(void**)(cA+0x30) == (void*)GetModuleHandleA("ntdll.dll")) {
                        void *hlA = *(void**)(cA+0x70); unsigned int hhA = *(unsigned*)(cA+0x80);
                        tblA = (unsigned char*)hlA - (hhA % 22) * 16; break;
                    }
                    cA = *(unsigned char **)cA;
                }
                logp("own tbl=%p", tblA);
                if (tblA) {
                    unsigned int hv = 0;
                    typedef long (__stdcall *pHf)(void*,unsigned char,unsigned long,unsigned long*);
                    pHf hf2 = (pHf)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlHashUnicodeString");
                    WCHAR nmA[] = L"pvk.dll";
                    struct { unsigned short L, M; WCHAR *B; } usA = {14, 16, nmA};
                    if (hf2) hf2(&usA, 1, 0, (unsigned long*)&hv);
                    logp("own hash=%x idx=%u", hv, hv % 22);
                    unsigned char *bkA = tblA + (hv % 22) * 16;
                    logp("own bucket=%p first=%p", (void*)bkA, *(void**)bkA);
                    {   /* is ntdll really in ITS bucket? that validates the table */
                        unsigned char *bk2 = tblA + 2 * 16;
                        logp("ntdll bucket=%p first=%p", (void*)bk2, *(void**)bk2);
                        unsigned char *w2x = *(unsigned char **)bk2; int n2 = 0;
                        while (w2x && n2 < 4) {
                            logp("  nb%d dll=%p", n2, *(void**)(w2x - 0x70 + 0x30));
                            w2x = *(unsigned char **)w2x; n2++;
                        }
                    }
                    unsigned char *wA = *(unsigned char **)bkA; int nA = 0;
                    while (wA && nA < 40) {
                        unsigned char *eA = wA - 0x70;
                        unsigned short LA = *(unsigned short*)(eA+0x58);
                        void *BA = *(void**)(eA+0x60);
                        logp("  hb%d e=%p dll=%p len=%u name=%ls", nA, (void*)eA, *(void**)(eA+0x30), LA, BA?BA:L"");
                        wA = *(unsigned char **)wA; nA++;
                        if (nA > 5) break;
                    }
                }
            }
            {   /* dump the whole load-order list: index, entry, dll base */
                unsigned char *w9 = *(unsigned char **)(ld6 + 0x10);
                int n9 = 0;
                while (w9 && n9 < 40) {
                    void *d9 = *(void **)(w9 + 0x30);
                    unsigned short L9 = *(unsigned short *)(w9 + 0x58);
                    void *B9 = *(void **)(w9 + 0x60);
                    char nm9[32]; int q9 = 0;
                    if (B9) for (; q9 < 28 && q9*2 < L9; q9++) nm9[q9] = ((char*)B9)[q9*2];
                    nm9[q9] = 0;
                    logp("L%d e=%p dll=%p %s%s", n9, (void*)w9, d9, nm9,
                         ((uintptr_t)d9 == (uintptr_t)base || (uintptr_t)d9 == 0x6DE90000) ? "  <<< OURS" : "");
                    w9 = *(unsigned char **)w9; n9++;
                }
            }
            {   /* bytewise diff of our entry vs ntdll's live one */
                unsigned char *c8 = *(unsigned char **)(ld6 + 0x10);
                unsigned char *N8 = 0;
                for (int k = 0; k < 12 && c8; k++) {
                    if (*(void **)(c8 + 0x30) == (void*)GetModuleHandleA("ntdll.dll")) { N8 = c8; break; }
                    c8 = *(unsigned char **)c8;
                }
                if (N8) {
                    for (int q = 0; q < 0x140; q += 8) {
                        unsigned long long v1 = *(unsigned long long *)(E6 + q);
                        unsigned long long v2 = *(unsigned long long *)(N8 + q);
                        const char *tag = (v1 == v2) ? "same" : (v1 ? "diff" : "OURS-ZERO");
                        logp("d%03x %s", q, tag);
                    }
                }
            }
            /* dump 40 slots around the presumed table to find its real bounds */
            unsigned char *T2 = (unsigned char *)0x7FFB0B328220ULL;
            for (int z = -4; z < 40; z++) {
                unsigned char *b3 = T2 + z*16;
                logp("slot %d %p -> %p", z, b3, *(void**)b3);
            }
            /* compare our entry with ntdll's across the tail */
            unsigned char *N5 = 0;
            unsigned char *c6 = *(unsigned char **)(ld6 + 0x10);
            for (int k = 0; k < 10 && c6; k++) {
                if (*(void **)(c6 + 0x30) == (void*)GetModuleHandleA("ntdll.dll")) { N5 = c6; break; }
                c6 = *(unsigned char **)c6;
            }
            if (N5) {
                for (int q = 0x60; q < 0xC0; q += 8) {
                    void *v1 = *(void **)(E6 + q);
                    void *v2 = *(void **)(N5 + q);
                    logp("cmp +%02x ours=%p ntdll=%p %s", q, v1, v2, (v1==v2)?"SAME":"");
                }
            }
            unsigned short bl = *(unsigned short *)(E6 + 0x58);
            void *bb = *(void **)(E6 + 0x60);
            logp("BaseDllName len=%u buf=%p", bl, bb);
            if (bb && (uintptr_t)bb > 0x10000) {
                char nb[40]; int q = 0;
                for (; q < 30 && q*2 < bl; q++) nb[q] = ((char*)bb)[q*2];
                nb[q] = 0;
                logp("name='%s'", nb);
            }
        }
        /* find ntdll's entry and hash from the bucket it actually lives in */
        unsigned char *ld5 = *(unsigned char **)(peb2 + 0x18);
        unsigned char *p5 = *(unsigned char **)(ld5 + 0x10);
        unsigned char *c5 = *(unsigned char **)p5;
        for (int k = 0; k < 8 && c5; k++) {
            if (*(void **)(c5 + 0x30) == (void *)hn) {
                void *h70 = *(void **)(c5 + 0x70);
                unsigned int h80 = *(unsigned int *)(c5 + 0x80);
                void *h88 = *(void **)(c5 + 0x88);
                logp("ntdll e=%p +70=%p +80=%08x +88=%p", (void*)c5, h70, h80, h88);
                break;
            }
            c5 = *(unsigned char **)c5;
        }
    }
    {
        HMODULE ctl = LoadLibraryA("d3d12.dll");
        unsigned char *imgs[2]; imgs[0] = (unsigned char *)base; imgs[1] = (unsigned char *)ctl;
        for (int z = 0; z < 2; z++) {
            unsigned char *I = imgs[z];
            unsigned int lf = *(unsigned int *)(I + 0x3C);
            unsigned short ns = *(unsigned short *)(I + lf + 6);
            unsigned short osz = *(unsigned short *)(I + lf + 20);
            logp("%s nsec=%u optsz=%u magic=%x",
                 z ? "CTRL" : "OURS", ns, osz, *(unsigned short *)(I + lf + 24));
            unsigned char *sh = I + lf + 24 + osz;
            for (int s2 = 0; s2 < 3 && s2 < ns; s2++)
                logp("   s%d name=%.8s ch=%08x", s2, sh + s2*40, *(unsigned int*)(sh + s2*40 + 36));
        }
        /* is .mrdata one of them? */
        unsigned int lfo = *(unsigned int *)((unsigned char*)base + 0x3C);
        unsigned short nso = *(unsigned short *)((unsigned char*)base + lfo + 6);
        unsigned short oszo = *(unsigned short *)((unsigned char*)base + lfo + 20);
        unsigned char *sho = (unsigned char*)base + lfo + 24 + oszo;
        for (int s3 = 0; s3 < nso; s3++) {
            char nm[9]; for (int q=0;q<8;q++) nm[q] = sho[s3*40+q]; nm[8]=0;
            logp("OURS s%d %s va=%x vs=%x ch=%08x", s3, nm,
                 *(unsigned*)(sho+s3*40+12), *(unsigned*)(sho+s3*40+8), *(unsigned*)(sho+s3*40+36));
        }
    }
    {
        unsigned char *ib = (unsigned char *)base;
        unsigned int lf = *(unsigned int *)(ib + 0x3C);
        unsigned int exc_rva = *(unsigned int *)(ib + lf + 24 + 112 + 8*3);
        unsigned int exc_sz  = *(unsigned int *)(ib + lf + 24 + 112 + 8*3 + 4);
        logp("our .pdata rva=%x size=%x", exc_rva, exc_sz);
        if (exc_rva && exc_sz >= 12) {
            unsigned int *e = (unsigned int *)(ib + exc_rva);
            logp("  first RUNTIME_FUNCTION begin=%x end=%x unwind=%x", e[0], e[1], e[2]);
        }
    }
    if (ift) {
        unsigned int c2 = *(unsigned int *)((unsigned char*)ift + 0x08);
        for (unsigned int i = 0; i < c2; i++) {
            unsigned char *en = (unsigned char*)ift + 0x10 + i*0x18;
            if (*(void**)en == (void*)base)
                logp("linear scan: OUR ENTRY at %u base=%p size=%lx", i, *(void**)en, *(unsigned long*)(en+8));
        }
        logp("linear scan done (count %u)", c2);
        for (unsigned int i = 0; i < 2; i++) {
            unsigned char *en = (unsigned char*)ift + 0x10 + i*0x18;
            unsigned long long a = *(unsigned long long*)en, bb = *(unsigned long long*)(en+8);
            logp("  real e%d %08x%08x %08x%08x", i, (unsigned)(a>>32),(unsigned)a,(unsigned)(bb>>32),(unsigned)bb);
        }
        { unsigned char *en = (unsigned char*)ift + 0x10 + 26*0x10;
          unsigned long long a = *(unsigned long long*)en, bb = *(unsigned long long*)(en+8);
          logp("  ours   %08x%08x %08x%08x", (unsigned)(a>>32),(unsigned)a,(unsigned)(bb>>32),(unsigned)bb);
          unsigned int *w = (unsigned int *)en;
          logp("  ours d: %08x %08x %08x %08x", w[0], w[1], w[2], w[3]);
          unsigned int *w0 = (unsigned int *)((unsigned char*)ift + 0x10);
          logp("  real0 d: %08x %08x %08x %08x", w0[0], w0[1], w0[2], w0[3]);
          void *ib = (void*)(uintptr_t)(*(unsigned int*)en);
          logp("  ours as RVA base -> %p  hi=%08x", ib, w[1]); }
        typedef void *(__stdcall *pLFE)(unsigned long long, void *, void *);
        pLFE lfe = (pLFE)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlLookupFunctionEntry");
        unsigned long long imgbase = 0;
        void *ent3 = 0;
        void *r3 = lfe ? lfe((unsigned long long)(uintptr_t)base, &imgbase, &ent3) : 0;
        logp("RtlLookupFunctionEntry -> %p imgbase %p", r3, (void*)imgbase);
    }
    if (ift) {
        unsigned int cnt = *(unsigned int *)((unsigned char *)ift + 0x08);
        unsigned int mx  = *(unsigned int *)((unsigned char *)ift + 0x0C);
        logp("IFT count %u max %u", cnt, mx);
        for (unsigned int i = 0; i < 3 && i < cnt; i++) {
            unsigned char *en = (unsigned char *)ift + 0x10 + i * 0x10;
            logp("  e%d base=%p size=%lx", i, *(void**)en, *(unsigned long*)(en+8));
        }
    }
}
logp("RESULT: %s", found ? "module is listed" : "module not listed");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
