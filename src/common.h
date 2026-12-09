#ifndef COMMON_H
#define COMMON_H
#include <windows.h>
#include <stdint.h>

#define PE_MAGIC_NT 0x00004550
#define RELOC_ABS 0
#define RELOC_HIGHLOW 3
#define RELOC_DIR64 10

extern void *g_payload_ptr;
extern unsigned long g_payload_len;

typedef struct { void *base; void *entry; unsigned long size; } MODULE_MAP;

int operand_find(void *module_base, unsigned long module_len);
int pe_map(void *model, MODULE_MAP *out);
int wipe_headers(MODULE_MAP *m, void *model);
void logmsg(const char *fmt, ...);
void *pvk_memcpy(void*,const void*,unsigned long);
int pvk_memcmp(const void*,const void*,unsigned long);
#endif
