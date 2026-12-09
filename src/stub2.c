#include <windows.h>
#include <stdarg.h>
#include <stdint.h>

/* ---- reserved operand stash: 1 MB of zeroes inside .text ---- */
__attribute__((section(".text"), used, aligned(16)))
const unsigned char g_stash[1024*1024] = {0};

static HANDLE g_f;
void logmsg(const char *f, ...){char b[400];va_list a;va_start(a,f);int n=wvsprintfA(b,f,a);va_end(a);
 if(n>0){b[n]=13;b[n+1]=10;DWORD w;if(g_f)WriteFile(g_f,b,n+2,&w,0);}}

/* marks for the payload: PVKI | len | PE  and the marker that the stash was consumed */
#define MARK "PVKI"

int main(void)
{
    g_f = CreateFileA("C:\\tmp\\pavokwi\\log.txt", GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    logmsg("stub up");

    const unsigned char *text = (const unsigned char *)&main;
    /* locate our own image base */
    HMODULE self = 0;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&main, &self);
    logmsg("image %p", self);

    /* scan .text for the PVKI marker */
    unsigned char *p = (unsigned char *)self + 0x1000;
    unsigned char *end = (unsigned char *)self + 0x200000;
    unsigned char *found = 0;
    for (unsigned char *q = p; q + 12 < end; q++)
        if (q[0]=='P'&&q[1]=='V'&&q[2]=='K'&&q[3]=='I') { found = q; break; }
    if (!found) { logmsg("no payload marker"); return 1; }

    uint32_t len; memcpy(&len, found+4, 4);
    logmsg("blob %lu @ %p", len, found);
    logmsg("payload crc %02x/%02x", found[8], found[9]);
    logmsg("text base %p", text);
    return 0;
}
