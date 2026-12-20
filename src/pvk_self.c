/* pvk_self.c - resolve an export of the payload's OWN module (or any module).
 * The stub erases the PE header, so ntdll's LdrGetProcedureAddress cannot find
 * the module in LdrpModuleBaseAddressIndex (GetProcAddress(self, ...) -> NULL).
 * The export directory itself is untouchable by the eraser and still readable,
 * so we walk it by hand: name table -> ordinal table -> address table, and we
 * follow forwarded exports ("DLL.Function") instead of returning garbage.
 *
 *   void *pvk_resolve(void *base, const char *name);   // by name
 *   void *pvk_resolve_ord(void *base, unsigned ord);   // by ordinal (1-based)
 *
 * Self-contained: needs nothing from the loader or from the stub.
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned int wchar_t_ignored;
#ifndef _WCHAR_T_DEFINED
#endif

static u16 rd16(const void *p){ return *(const u16 *)p; }
static u32 rd32(const void *p){ return *(const u32 *)p; }

void *pvk_resolve(void *base, const char *name);

/* Follow a forwarder string "API-MS-WIN-CORE-HEAP-L1-1-0.HeapAlloc".
 * The target module is normally already loaded (a forwarder only exists because
 * something links it), but we also try loading it by the DLL's real path. */
static void *pvk_follow(void *self, const char *fwd)
{
    char mod[128], fn[128];
    int i = 0, j = 0;
    while (fwd[i] && fwd[i] != '.' && i < 127) { mod[i] = fwd[i]; i++; }
    mod[i] = 0;
    if (fwd[i] == '.') i++;
    while (fwd[i] && j < 127) { fn[j++] = fwd[i++]; }
    fn[j] = 0;

    int wmod[160];
    
    unsigned long long h = 0;
    /* LoadLibraryW / GetModuleHandleW without importing them: the payload was
       loaded without resolving our imports necessarily, so keep it simple and
       only use modules already present via a tiny PEB walk. */
    void *peb = 0;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    void *ldr = *(void **)((unsigned char *)peb + 0x18);
    unsigned char *head = *(unsigned char **)((unsigned char *)ldr + 0x20);
    unsigned char *q = *(unsigned char **)head;
    for (int g = 0; g < 400 && q != head; g++) {
        unsigned char *ent = q - 0x10;
        /* LDR_DATA_TABLE_ENTRY: BaseDllName is a UNICODE_STRING at +0x58
           (Length +0x58, Buffer +0x60). */
        unsigned short *nm = *(unsigned short **)(ent + 0x60);
        unsigned short len = *(unsigned short *)(ent + 0x58);
        if (nm && len) {
            int match = 1, t = 0;
            for (int c = 0; c < len / 2 && mod[t]; c++, t++) {
                unsigned int ch = nm[c];
                char lc = mod[t];
                if (ch == '.') { if (lc != '.') { match = 0; break; } if (!mod[t+1]) { t++; break; } }
                else if (ch >= 'a' && ch <= 'z') ch = ch - 32;
                if (ch != (unsigned int)(unsigned char)(lc)) { match = 0; break; }
            }
            if (match && !mod[t]) { h = (unsigned long long)*(void **)(ent + 0x30); break; }
        }
        q = *(unsigned char **)q;
    }
    if (!h) return 0;
    return pvk_resolve((void *)(unsigned long long)h, fn);
}

void *pvk_resolve_ord(void *base, unsigned ord)
{
    /* ord is the real export ordinal (AddressOfFunctions is indexed by
       ord - Base). */
    unsigned char *b = (unsigned char *)base;
    u32 lf = rd32(b + 0x3C);
    if (lf > 0x400) return 0;
    u32 ec = rd32(b + lf + 0x88);           /* data dir 0 = export */
    if (!ec) return 0;
    unsigned char *ed = b + ec;
    u32 nfun = rd32(ed + 0x14);
    u32 afun = rd32(ed + 0x1C);
    u32 ebase = rd32(ed + 0x10);
    if (ord < ebase || ord - ebase >= nfun) return 0;
    u32 rva = rd32(b + afun + (ord - ebase) * 4);
    if (!rva) return 0;
    if (rva >= ec && rva < ec + rd32(b + lf + 0x8C))   /* forwarder string */
        return pvk_follow(base, (const char *)(b + rva));
    return b + rva;
}

void *pvk_resolve(void *base, const char *name)
{
    unsigned char *b = (unsigned char *)base;
    u32 lf = rd32(b + 0x3C);
    if (lf > 0x400) return 0;
    u32 ec = rd32(b + lf + 0x88);
    if (!ec) return 0;
    unsigned char *ed = b + ec;
    u32 nnam = rd32(ed + 0x18);
    u32 anam = rd32(ed + 0x20);
    u32 i, j;
    for (i = 0; i < nnam; i++) {
        const char *en = (const char *)(b + rd32(b + anam + i * 4));
        for (j = 0; ; j++) {
            unsigned char a = (unsigned char)name[j], c = (unsigned char)en[j];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
            if (a != c) break;
            if (!a) {
                /* ordinal table holds the 0-based index into the address table */
                u16 o = rd16(b + rd32(ed + 0x24) + i * 2);
                u32 afun = rd32(ed + 0x1C);
                u32 rva = rd32(b + afun + (u32)o * 4);
                if (!rva) return 0;
                if (rva >= ec && rva < ec + rd32(b + lf + 0x8C))
                    return pvk_follow(base, (const char *)(b + rva));
                return b + rva;
            }
        }
    }
    return 0;
}
