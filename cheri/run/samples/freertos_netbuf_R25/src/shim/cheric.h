/* Shim: the capability helpers that heap_4.c uses, as compiler builtins. */
#ifndef SHIM_CHERIC_H
#define SHIM_CHERIC_H
#define cheri_csetbounds(p, n) __builtin_cheri_bounds_set((p), (n))
#define cheri_getaddress(p) __builtin_cheri_address_get(p)
#define cheri_getbase(p) __builtin_cheri_base_get(p)
#define cheri_setoffset(p, o) __builtin_cheri_offset_set((p), (o))
#endif
