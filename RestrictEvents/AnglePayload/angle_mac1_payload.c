//
//  angle_mac1_payload.c
//  RestrictEvents
//
//  Copyright © 2026 cook0001. All rights reserved.
//  SPDX-License-Identifier: BSD-3-Clause
//

#ifndef ANGLE_KEPLER
#define ANGLE_KEPLER 0
#endif

#include <stdint.h>
#include <stddef.h>
#if ANGLE_KEPLER
#include <mach-o/loader.h>
#endif

#define RTLD_DEFAULT_VAL ((void *)(intptr_t)-2)
#define MTL_GPU_FAMILY_MAC2 2002L

struct AngleDriverDesc {
    int32_t dlsym_rel;
    int32_t dyld_count_rel;
    int32_t dyld_header_rel;
    int32_t dyld_name_rel;
};

#if !ANGLE_KEPLER
typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info_c;
typedef int (*dladdr_fn)(const void *, Dl_info_c *);
#endif

typedef void *(*dlsym_fn)(void *, const char *);
#if ANGLE_KEPLER
typedef uint32_t (*dyld_count_fn)(void);
typedef const void *(*dyld_header_fn)(uint32_t);
typedef const char *(*dyld_name_fn)(uint32_t);
#endif
typedef const char *(*getprogname_fn)(void);
typedef int (*setenv_fn)(const char *, const char *, int);
typedef void *(*objc_getClass_fn)(const char *);
typedef void *(*sel_registerName_fn)(const char *);
typedef void *(*class_getInstanceMethod_fn)(void *, void *);
typedef int (*class_addMethod_fn)(void *, void *, void *, const char *);
typedef void *(*method_getImplementation_fn)(void *);
typedef void *(*method_setImplementation_fn)(void *, void *);
typedef unsigned char (*objc_msgSend_sf_fn)(void *, void *, long);

extern const uint8_t angle_trampoline[] __attribute__((visibility("hidden")));
extern const struct AngleDriverDesc angle_desc __attribute__((visibility("hidden")));

#define SYM_MSG_SEND "objc_msgSend"
#if !ANGLE_KEPLER
#define SYM_DLADDR   "dladdr"
#define SYM_INIT_OFF (sizeof(SYM_MSG_SEND) + sizeof(SYM_DLADDR))
#else
#define SYM_INIT_OFF (sizeof(SYM_MSG_SEND))
#endif
#define SYM_SEL_REG  "sel_registerName"

static const char kOrigSel[] __attribute__((aligned(1))) = "_re_sf:";
static const char kSyms[] __attribute__((aligned(1))) =
    SYM_MSG_SEND "\0"
#if !ANGLE_KEPLER
    SYM_DLADDR "\0"
#endif
    SYM_SEL_REG "\0"
    "getprogname\0"
    "setenv\0"
    "objc_getClass\0"
    "class_getInstanceMethod\0"
    "class_addMethod\0"
    "method_getImplementation\0"
    "method_setImplementation\0";

static inline void *rel_ptr(int32_t rel) {
    return (void *)(angle_trampoline + (intptr_t)rel);
}

static uint32_t s_len(const char *s) {
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}

static int s_pfx(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}

static int s_eq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

#if ANGLE_KEPLER
static uint64_t uleb(const uint8_t **p) {
    uint64_t r = 0;
    unsigned sh = 0;
    for (;;) {
        uint8_t b = *(*p)++;
        r |= ((uint64_t)(b & 0x7f)) << sh;
        if (!(b & 0x80)) return r;
        sh += 7;
    }
}

static dlsym_fn get_dlsym(void) {
    uint32_t cnt = ((dyld_count_fn)rel_ptr(angle_desc.dyld_count_rel))();
    dyld_header_fn p_hdr = (dyld_header_fn)rel_ptr(angle_desc.dyld_header_rel);
    dyld_name_fn p_name = (dyld_name_fn)rel_ptr(angle_desc.dyld_name_rel);
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = p_name(i);
        if (!nm) continue;
        uint32_t n = s_len(nm);
        if (n < 14 || !s_eq(nm + n - 14, "/libdyld.dylib")) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)p_hdr(i);
        if (!mh) return NULL;
        const uint8_t *cmd = (const uint8_t *)(mh + 1);
        uint64_t slide_link = 0;
        uint32_t eoff = 0, esz = 0;
        for (uint32_t j = 0; j < mh->ncmds; j++) {
            const struct load_command *lc = (const struct load_command *)cmd;
            uint32_t c = lc->cmd;
            if (c == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                if (seg->segname[2] == 'T' && seg->segname[3] == 'E') slide_link -= seg->vmaddr;
                else if (seg->segname[2] == 'L' && seg->segname[3] == 'I') slide_link += seg->vmaddr - seg->fileoff;
            } else if (c == LC_DYLD_EXPORTS_TRIE || ((c & ~LC_REQ_DYLD) == LC_DYLD_INFO && !eoff)) {
                const uint32_t *f = (const uint32_t *)(cmd + (c == LC_DYLD_EXPORTS_TRIE ? 8 : 40));
                eoff = f[0];
                esz = f[1];
            }
            cmd += lc->cmdsize;
        }
        if (!eoff || !esz) return NULL;
        const uint8_t *st = (const uint8_t *)((uintptr_t)mh + (uintptr_t)slide_link + eoff);
        const uint8_t *en = st + esz, *p = st;
        const char *s = "_dlsym";
        while (p < en) {
            uint64_t term = uleb(&p);
            if (!*s) {
                if (!term || (uleb(&p) & (EXPORT_SYMBOL_FLAGS_KIND_MASK | EXPORT_SYMBOL_FLAGS_REEXPORT))) return NULL;
                return (dlsym_fn)((uintptr_t)mh + uleb(&p));
            }
            p += term;
            if (p >= en) return NULL;
            uint8_t nc = *p++;
            while (nc-- && p < en) {
                const char *edge = (const char *)p;
                uint32_t el = s_len(edge);
                p += el + 1;
                uint64_t coff = uleb(&p);
                if (s_pfx(s, edge)) { s += el; p = st + coff; goto next_node; }
            }
            return NULL;
        next_node:;
        }
        return NULL;
    }
    return NULL;
}
#else
static inline dlsym_fn get_dlsym(void) {
    return angle_desc.dlsym_rel ? (dlsym_fn)rel_ptr(angle_desc.dlsym_rel) : NULL;
}

static int is_angle_caller(const char *path) {
    if (!path) return 0;
    const char *b = path;
    for (const char *s = path; *s; s++) {
        if (*s == '/' && s[1]) b = s + 1;
    }
    uint32_t n = s_len(b);
    if (n >= 10 && s_eq(b + n - 10, " Framework")) return 1;
    static const char kImg[] __attribute__((aligned(1))) =
        "libANGLE-shared.dylib\0"
        "libGLESv2.dylib\0"
        "libEGL.dylib\0"
        "WebCore\0"
        "QtWebEngineCore\0";
    for (const char *r = kImg; *r; r += s_len(r) + 1) {
        if (s_eq(b, r)) return 1;
    }
    return 0;
}
#endif

static unsigned char my_supports_family(void *self, void *cmd, long family) {
    (void)cmd;
#if ANGLE_KEPLER
    if (family == MTL_GPU_FAMILY_MAC2) return 1;
#endif
    dlsym_fn p_dlsym = get_dlsym();
    if (!p_dlsym) return 0;
#if !ANGLE_KEPLER
    if (family == MTL_GPU_FAMILY_MAC2) {
        dladdr_fn p_dladdr = (dladdr_fn)p_dlsym(RTLD_DEFAULT_VAL, kSyms + sizeof(SYM_MSG_SEND));
        Dl_info_c info;
        info.dli_fname = NULL;
        if (p_dladdr && p_dladdr(__builtin_return_address(0), &info) && is_angle_caller(info.dli_fname))
            return 1;
    }
#endif
    objc_msgSend_sf_fn p_send = (objc_msgSend_sf_fn)p_dlsym(RTLD_DEFAULT_VAL, kSyms);
    sel_registerName_fn p_sel = (sel_registerName_fn)p_dlsym(RTLD_DEFAULT_VAL, kSyms + SYM_INIT_OFF);
    return (p_sel && p_send) ? p_send(self, p_sel(kOrigSel), family) : 0;
}

__attribute__((visibility("hidden")))
void angle_mac1_init(void) {
    dlsym_fn p_dlsym = get_dlsym();
    if (!p_dlsym) return;

    void *fn[8];
    const char *sp = kSyms + SYM_INIT_OFF;
    for (int i = 0; i < 8; i++) {
        fn[i] = p_dlsym(RTLD_DEFAULT_VAL, sp);
        if (!fn[i]) return;
        sp += s_len(sp) + 1;
    }

    const char *prog = ((getprogname_fn)fn[1])();
    if (!prog || !*prog) return;

    if (s_eq(prog, "zen")) goto matched;
    for (const char *q = prog; *q; q++) {
        if (s_pfx(q, " Helper") && (!q[7] || (q[7] == ' ' && q[8] == '('))) goto matched;
    }

    static const char kPfx[] __attribute__((aligned(1))) =
        "com.apple.WebKit.\0"
        "firefox\0"
        "zen-bin\0"
        "plugin-container\0"
        "thunderbird\0"
        "waterfox\0"
        "librewolf\0"
        "floorp\0"
        "mullvadbrowser\0"
        "torbrowser\0"
        "QtWebEngineProcess\0";

    for (const char *r = kPfx; *r; r += s_len(r) + 1) {
        if (s_pfx(prog, r)) goto matched;
    }
    return;

matched:;
    void *cls = ((objc_getClass_fn)fn[3])("_MTLDevice");
    if (!cls) return;

    sel_registerName_fn p_sel = (sel_registerName_fn)fn[0];
    class_getInstanceMethod_fn p_getm = (class_getInstanceMethod_fn)fn[4];
    void *orig_sel = p_sel(kOrigSel);
    if (p_getm(cls, orig_sel)) return;

    void *m = p_getm(cls, p_sel("supportsFamily:"));
    if (!m) return;

    void *orig_imp = ((method_getImplementation_fn)fn[6])(m);
    if (orig_imp && ((class_addMethod_fn)fn[5])(cls, orig_sel, orig_imp, "B@:q")) {
        ((setenv_fn)fn[2])(
            "ANGLE_FEATURE_OVERRIDES_DISABLED",
            "disableMetalOnNvidia:hasTextureSwizzle:hasDepthAutoResolve:hasStencilAutoResolve:allowRenderpassWithoutAttachment",
            0
        );
        ((method_setImplementation_fn)fn[7])(m, (void *)&my_supports_family);
    }
}
