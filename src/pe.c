
#include "common.h"

static unsigned long align_up(unsigned long v, unsigned long a){return (v+a-1)&~(a-1);}

int pe_map(void *model, MODULE_MAP *out)
{
    unsigned char *raw = (unsigned char*)model;
    if(!raw) return 1;
    if(raw[0]!='M'||raw[1]!='Z') return 2;
    uint32_t pe = *(uint32_t*)(raw+0x3C);
    if(pe==0||pe>0x1000) return 3;
    if(*(uint32_t*)(raw+pe)!=PE_MAGIC_NT) return 4;

    unsigned short machine = *(unsigned short*)(raw+pe+4);
    unsigned short nsec = *(unsigned short*)(raw+pe+6);
    unsigned short optsz = *(unsigned short*)(raw+pe+20);
    if(machine!=0x8664) return 5;
    if(nsec==0||nsec>96) return 6;

    unsigned char *opt = raw+pe+24;
    if(*(unsigned short*)opt != 0x20b) return 7;

    uint32_t image_size = *(uint32_t*)(opt+56);
    uint32_t entry_rva = *(uint32_t*)(opt+16);
    if(!image_size||image_size>0x4000000) return 8;

    void *base = VirtualAlloc(0,image_size,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    if(!base) return 9;

    unsigned char *stbl = opt+optsz;
    for(unsigned short i=0;i<nsec;i++){
        unsigned char *sh = stbl+40*i;
        uint32_t vsize=*(uint32_t*)(sh+8), trva=*(uint32_t*)(sh+12);
        if(!vsize||trva>=image_size) continue;
        if(trva+vsize>image_size) vsize=image_size-trva;
        pvk_memcpy((unsigned char*)base+trva, raw+trva, vsize);
    }

    uint32_t reloc_rva=*(uint32_t*)(opt+112), reloc_sz=*(uint32_t*)(opt+116);
    if(reloc_rva&&reloc_sz){
        int64_t diff=(int64_t)((uint64_t)base - *(uint64_t*)(opt+24));
        uint32_t off=0;
        while(off<reloc_sz){
            unsigned char *blk=(unsigned char*)base+reloc_rva+off;
            uint32_t page=*(uint32_t*)blk, bsz=*(uint32_t*)(blk+4);
            if(!bsz) break;
            unsigned short n=(unsigned short)((bsz-8)/2);
            unsigned short *e=(unsigned short*)(blk+8);
            for(unsigned short k=0;k<n;k++){
                unsigned short t=e[k]>>12, pos=e[k]&0xFFF;
                unsigned char *fx=(unsigned char*)base+page+pos;
                if(t==RELOC_HIGHLOW) *(uint32_t*)fx=(uint32_t)(*(int32_t*)fx+(int32_t)diff);
                else if(t==RELOC_DIR64) *(uint64_t*)fx=(uint64_t)((int64_t)*(uint64_t*)fx+diff);
            }
            off+=bsz;
        }
    }

    uint32_t imp_rva=*(uint32_t*)(opt+192), imp_sz=*(uint32_t*)(opt+196);
    if(imp_rva&&imp_sz){
        struct desc{uint32_t oft, ts, fwd, name, ft;} *d=(struct desc*)((unsigned char*)base+imp_rva);
        for(;d->name;d++){
            HMODULE lib=LoadLibraryA((char*)base+d->name);
            if(!lib) continue;
            uint32_t oft=d->oft?d->oft:d->ft;
            uint64_t *th=(uint64_t*)((unsigned char*)base+oft);
            uint64_t *fp=(uint64_t*)((unsigned char*)base+d->ft);
            for(;*th;th++,fp++){
                if(*th & 0x8000000000000000ULL)
                    *fp=(uint64_t)GetProcAddress(lib,(LPCSTR)((*th)&0xFFFF));
                else
                    *fp=(uint64_t)GetProcAddress(lib,(LPCSTR)((unsigned char*)base+(uint32_t)*th+2));
            }
        }
    }

    out->base=base; out->entry=(unsigned char*)base+entry_rva; out->size=image_size;
    (void)align_up;
    return 0;
}

int wipe_headers(MODULE_MAP *m, void *model)
{
    if(!m||!m->base||!model) return 1;
    unsigned char *b=(unsigned char*)m->base, *raw=(unsigned char*)model;
    uint32_t pe=*(uint32_t*)(raw+0x3C);
    if(!pe||pe>0x1000) return 2;
    unsigned short nsec=*(unsigned short*)(raw+pe+6);
    unsigned short optsz=*(unsigned short*)(raw+pe+20);
    uint32_t end=pe+24+optsz+nsec*40;
    if(end>m->size) return 3;
    SecureZeroMemory(b,end);
    return 0;
}
