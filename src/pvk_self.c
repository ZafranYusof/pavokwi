/* pvk_self.c - resolve an export of the payload's OWN module.
 * The stub erases the PE header, so ntdll's LdrGetProcedureAddress cannot find
 * the module in LdrpModuleBaseAddressIndex (GetProcAddress(self, ...) -> NULL).
 * The export directory itself is untouchable by the eraser and still readable,
 * so we walk it by hand: name table -> ordinal table -> address table.
 *
 *   void *pvk_resolve(void *base, const char *name);   // by name
 *   void *pvk_resolve_ord(void *base, unsigned ord);   // by ordinal (1-based)
 */
typedef unsigned int u32;
typedef unsigned short u16;

static u16 rd16(const void *p){ return *(const u16 *)p; }
static u32 rd32(const void *p){ return *(const u32 *)p; }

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
            if (a != c) break;
            if (!a) {
                /* ordinal table holds the 0-based index into the address table */
                u16 o = rd16(b + rd32(ed + 0x24) + i * 2);
                u32 afun = rd32(ed + 0x1C);
                u32 rva = rd32(b + afun + (u32)o * 4);
                if (!rva) return 0;
                return b + rva;
            }
        }
    }
    return 0;
}
