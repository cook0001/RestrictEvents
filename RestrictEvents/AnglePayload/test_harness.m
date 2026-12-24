//
//  test_harness.m
//  RestrictEvents
//
//  Copyright © 2026 cook0001. All rights reserved.
//  SPDX-License-Identifier: BSD-3-Clause
//

#import <objc/NSObject.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <mach-o/dyld.h>

#define TEST_GPU_FAMILY_MAC1    2001L
#define TEST_GPU_FAMILY_MAC2    2002L
#define TEST_GPU_FAMILY_COMMON1 3001L
#define TEST_GPU_FAMILY_COMMON2 3002L
#define TEST_GPU_FAMILY_APPLE1  1001L

static BOOL fake_mac1_supportsFamily(id self, SEL _cmd, long family) {
    (void)self; (void)_cmd;
    return (family == TEST_GPU_FAMILY_MAC1 || family == TEST_GPU_FAMILY_COMMON1 || family == TEST_GPU_FAMILY_COMMON2);
}

static int gFastMathCalls = 0;
static int gLastFastMath = -1;

static void mock_setFastMathEnabled(id self, SEL _cmd, BOOL enabled) {
    (void)self; (void)_cmd;
    gFastMathCalls++;
    gLastFastMath = enabled ? 1 : 0;
}

static Class ensure_subclass(const char *name, Class superCls) {
    Class c = objc_getClass(name);
    if (c) return c;
    c = objc_allocateClassPair(superCls, name, 0);
    if (!c) {
        fprintf(stderr, "FAIL: objc_allocateClassPair(%s) failed\n", name);
        exit(1);
    }
    objc_registerClassPair(c);
    return c;
}

static void write_stub(uint8_t *buf, size_t off, void *fnptr) {
    uint8_t *p = buf + off;
    p[0] = 0x48; p[1] = 0xb8;
    uint64_t v = (uint64_t)(uintptr_t)fnptr;
    memcpy(p + 2, &v, 8);
    p[10] = 0xff; p[11] = 0xe0;
}

struct MappedPayload {
    uint8_t *buf;
    uint8_t *hook;
};

static struct MappedPayload map_payload(const char *blob_path, int is_kepler) {
    FILE *f = fopen(blob_path, "rb");
    if (!f) { perror(blob_path); exit(1); }
    fseek(f, 0, SEEK_END);
    size_t blob_sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *buf = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) { perror("mmap"); exit(1); }
    memset(buf, 0x90, 0x10000);

    write_stub(buf, 0x3000, (void *)&dlsym);
    write_stub(buf, 0x3020, (void *)&_dyld_image_count);
    write_stub(buf, 0x3040, (void *)&_dyld_get_image_header);
    write_stub(buf, 0x3060, (void *)&_dyld_get_image_name);

    if (fread(buf + 0x1000, 1, blob_sz, f) != blob_sz) {
        fprintf(stderr, "FAIL: short read on %s\n", blob_path);
        exit(1);
    }
    fclose(f);

    uint8_t *hook = buf + 0x0100;
    size_t hook_len = is_kepler ? 6 : 5;
    uint8_t displaced[6] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    if (is_kepler) {
        uint8_t p[6] = { 0x55, 0x48, 0x89, 0xe5, 0x41, 0x57 };
        memcpy(displaced, p, 6);
    } else {
        uint8_t p[5] = { 0x55, 0x48, 0x89, 0xe5, 0x53 };
        memcpy(displaced, p, 5);
    }

    hook[0] = 0xe9;
    int32_t jmp_to_cave = (int32_t)(0x1000 - (0x0100 + 5));
    memcpy(hook + 1, &jmp_to_cave, 4);
    if (is_kepler) hook[5] = 0x90;

    uint8_t *body = hook + hook_len;
    uint8_t code[] = { 0x48, 0x89, 0xf8, 0x48, 0x31, 0xf0, 0x48, 0x31, 0xd0, 0x48, 0x83, 0xc0, 0x42 };
    memcpy(body, code, sizeof(code));
    body += sizeof(code);
    if (is_kepler) { *body++ = 0x41; *body++ = 0x5f; }
    else { *body++ = 0x5b; }
    *body++ = 0x5d;
    *body++ = 0xc3;

    uint8_t *cave = buf + 0x1000;
    memcpy(cave + 0x0b, displaced, 6);
    int32_t jmp_back = (int32_t)((0x0100 + hook_len) - (0x1000 + 0x16));
    memcpy(cave + 0x12, &jmp_back, 4);

    int32_t desc[4] = { 0, 0, 0, 0 };
    if (is_kepler) {
        desc[1] = 0x3020 - 0x1000;
        desc[2] = 0x3040 - 0x1000;
        desc[3] = 0x3060 - 0x1000;
    } else {
        desc[0] = 0x3000 - 0x1000;
    }
    memcpy(cave + 0x18, desc, sizeof(desc));

    struct MappedPayload mp = { buf, hook };
    return mp;
}

static void invoke_init_twice(uint8_t *hook) {
    typedef uint64_t (*init_fn)(uint64_t, uint64_t, uint64_t);
    init_fn fn = (init_fn)hook;
    uint64_t r1 = fn(0x1111222233334444ULL, 0x5555666677778888ULL, 0x12345678ULL);
    const char *env_after_first = getenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    const char *env_en_after_first = getenv("ANGLE_FEATURE_OVERRIDES_ENABLED");
    char *saved_env = env_after_first ? strdup(env_after_first) : NULL;
    char *saved_env_en = env_en_after_first ? strdup(env_en_after_first) : NULL;

    unsetenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    unsetenv("ANGLE_FEATURE_OVERRIDES_ENABLED");
    uint64_t r2 = fn(0x1111222233334444ULL, 0x5555666677778888ULL, 0x12345678ULL);
    if (getenv("ANGLE_FEATURE_OVERRIDES_DISABLED") != NULL || getenv("ANGLE_FEATURE_OVERRIDES_ENABLED") != NULL) {
        fprintf(stderr, "FAIL: setenv ran again on second initWithAcceleratorPort: call!\n");
        exit(1);
    }
    if (saved_env) {
        setenv("ANGLE_FEATURE_OVERRIDES_DISABLED", saved_env, 1);
        free(saved_env);
    }
    if (saved_env_en) {
        setenv("ANGLE_FEATURE_OVERRIDES_ENABLED", saved_env_en, 1);
        free(saved_env_en);
    }

    uint64_t expected = (0x1111222233334444ULL ^ 0x5555666677778888ULL ^ 0x12345678ULL) + 0x42;
    if (r1 != expected || r2 != expected) {
        fprintf(stderr, "FAIL: trampoline corrupted regs/return! got 0x%llx / 0x%llx expected 0x%llx\n", r1, r2, expected);
        exit(1);
    }
}

typedef BOOL (*probe_fn)(id, long);

static BOOL query_sf(id dev, long family, probe_fn probe) {
    if (probe) return probe(dev, family);
    return ((BOOL (*)(id, SEL, long))objc_msgSend)(dev, @selector(supportsFamily:), family);
}

static int run_math_shim_test(const char *mode, const char *prog) {
    setprogname(prog);

    if (objc_getClass("MTLCompileOptionsInternal")) {
        fprintf(stderr, "FAIL: Metal already loaded in math_shim mode\n");
        return 1;
    }

    Class baseDevCls = ensure_subclass("_MTLDevice", [NSObject class]);
    class_addMethod(baseDevCls, @selector(supportsFamily:), (IMP)fake_mac1_supportsFamily, "B@:q");
    ensure_subclass("MTLIGAccelDevice", baseDevCls);
    ensure_subclass("NVMTLDevice", baseDevCls);

    Class coCls = ensure_subclass("MTLCompileOptionsInternal", [NSObject class]);
    class_addMethod(coCls, @selector(setFastMathEnabled:), (IMP)mock_setFastMathEnabled, "v@:B");

    id opts = [[coCls alloc] init];
    if ([opts respondsToSelector:@selector(setMathMode:)] ||
        [opts respondsToSelector:@selector(setMathFloatingPointFunctions:)]) {
        fprintf(stderr, "FAIL: mock MTLCompileOptionsInternal already has mathMode setters!\n");
        return 1;
    }

    if (strcmp(mode, "math_shim_intel") == 0) {
        struct MappedPayload mp = map_payload("flat_intel.bin", 0);
        invoke_init_twice(mp.hook);
    } else if (strcmp(mode, "math_shim_kepler") == 0) {
        struct MappedPayload mp = map_payload("flat_kepler.bin", 1);
        invoke_init_twice(mp.hook);
    } else if (strcmp(mode, "math_shim_kepler_legacy") == 0) {
        struct MappedPayload mp = map_payload("flat_kepler_legacy.bin", 1);
        invoke_init_twice(mp.hook);
    } else if (strcmp(mode, "math_shim_dual_ki") == 0) {
        struct MappedPayload mk = map_payload("flat_kepler.bin", 1);
        struct MappedPayload mi = map_payload("flat_intel.bin", 0);
        invoke_init_twice(mk.hook);
        if ([opts respondsToSelector:@selector(setMathMode:)]) {
            fprintf(stderr, "FAIL: non-legacy Kepler unexpectedly installed setMathMode:!\n");
            return 1;
        }
        invoke_init_twice(mi.hook);
    } else {
        fprintf(stderr, "unknown math_shim mode: %s\n", mode);
        return 2;
    }

    BOOL hasMode = [opts respondsToSelector:@selector(setMathMode:)];
    BOOL hasFp = [opts respondsToSelector:@selector(setMathFloatingPointFunctions:)];
    if (hasMode != hasFp) {
        fprintf(stderr, "FAIL: %s installed partial math shim (mode=%d fp=%d)\n", mode, hasMode, hasFp);
        return 1;
    }
    if (strcmp(mode, "math_shim_kepler") == 0 && hasMode) {
        fprintf(stderr, "FAIL: non-legacy Kepler unexpectedly installed math shim\n");
        return 1;
    }

    if (hasMode) {
        gFastMathCalls = 0;
        gLastFastMath = -1;

        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 0L);
        if (gFastMathCalls != 1 || gLastFastMath != 0) {
            fprintf(stderr, "FAIL: setMathMode:0 (Safe) expected fastMath=0 (calls=1), got %d (calls=%d)\n", gLastFastMath, gFastMathCalls);
            return 1;
        }
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 1L);
        if (gFastMathCalls != 2 || gLastFastMath != 0) {
            fprintf(stderr, "FAIL: setMathMode:1 (Relaxed) expected fastMath=0 (calls=2), got %d (calls=%d)\n", gLastFastMath, gFastMathCalls);
            return 1;
        }
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 2L);
        if (gFastMathCalls != 3 || gLastFastMath != 1) {
            fprintf(stderr, "FAIL: setMathMode:2 (Fast) expected fastMath=1 (calls=3), got %d (calls=%d)\n", gLastFastMath, gFastMathCalls);
            return 1;
        }
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathFloatingPointFunctions:), 0L);
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathFloatingPointFunctions:), 1L);
        if (gFastMathCalls != 3 || gLastFastMath != 1) {
            fprintf(stderr, "FAIL: setMathFloatingPointFunctions: unexpectedly modified fastMath state\n");
            return 1;
        }
    }

    printf("mode=%s prog=%s math=%d/%d fast_math_calls=%d last_fast_math=%d\n",
           mode, prog, hasMode, hasFp, gFastMathCalls, gLastFastMath);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <intel|kepler|kepler_legacy|dual_ki|dual_ik|dual_kli|math_shim_*> <progname> [caller_dylib]\n", argv[0]);
        return 2;
    }

    const char *mode = argv[1];
    const char *prog = argv[2];
    if (strncmp(mode, "math_shim_", 10) == 0) {
        return run_math_shim_test(mode, prog);
    }

    if (!dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW | RTLD_GLOBAL)) {
        fprintf(stderr, "FAIL: dlopen(Metal.framework) failed: %s\n", dlerror());
        return 1;
    }

    setprogname(prog);

    Class mtlDevCls = objc_getClass("_MTLDevice");
    Method sfMethod = class_getInstanceMethod(mtlDevCls, @selector(supportsFamily:));
    method_setImplementation(sfMethod, (IMP)fake_mac1_supportsFamily);

    Class coCls = objc_getClass("MTLCompileOptionsInternal");
    Method mmBefore = coCls ? class_getInstanceMethod(coCls, @selector(setMathMode:)) : NULL;
    IMP mmImpBefore = mmBefore ? method_getImplementation(mmBefore) : NULL;
    Method fpBefore = coCls ? class_getInstanceMethod(coCls, @selector(setMathFloatingPointFunctions:)) : NULL;
    IMP fpImpBefore = fpBefore ? method_getImplementation(fpBefore) : NULL;

    Class intelCls = ensure_subclass("MTLIGAccelDevice", mtlDevCls);
    Class keplerCls = ensure_subclass("NVMTLDevice", mtlDevCls);
    Class otherCls = ensure_subclass("REUntouchedMTLDevice", mtlDevCls);

    id intelDev = [[intelCls alloc] init];
    id keplerDev = [[keplerCls alloc] init];
    id otherDev = [[otherCls alloc] init];

    if (query_sf(intelDev, TEST_GPU_FAMILY_MAC2, NULL) ||
        query_sf(keplerDev, TEST_GPU_FAMILY_MAC2, NULL) ||
        query_sf(otherDev, TEST_GPU_FAMILY_MAC2, NULL)) {
        fprintf(stderr, "FAIL: Mac1 simulator returned YES for Mac2 before hook!\n");
        return 1;
    }

    probe_fn probe = NULL;
    if (argc >= 4) {
        void *ch = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
        if (!ch) { fprintf(stderr, "dlopen(%s) failed: %s\n", argv[3], dlerror()); return 1; }
        probe = (probe_fn)dlsym(ch, "probe_supports_family");
        if (!probe) { fprintf(stderr, "missing probe_supports_family in %s\n", argv[3]); return 1; }
    }

    int is_dual = 0;
    id primaryDev = intelDev;

    if (strcmp(mode, "intel") == 0) {
        struct MappedPayload mi = map_payload("flat_intel.bin", 0);
        invoke_init_twice(mi.hook);
        primaryDev = intelDev;
    } else if (strcmp(mode, "kepler") == 0) {
        struct MappedPayload mk = map_payload("flat_kepler.bin", 1);
        invoke_init_twice(mk.hook);
        primaryDev = keplerDev;
    } else if (strcmp(mode, "kepler_legacy") == 0) {
        struct MappedPayload mk = map_payload("flat_kepler_legacy.bin", 1);
        invoke_init_twice(mk.hook);
        primaryDev = keplerDev;
    } else if (strcmp(mode, "dual_ki") == 0) {
        struct MappedPayload mk = map_payload("flat_kepler.bin", 1);
        struct MappedPayload mi = map_payload("flat_intel.bin", 0);
        invoke_init_twice(mk.hook);
        invoke_init_twice(mi.hook);
        is_dual = 1;
    } else if (strcmp(mode, "dual_ik") == 0) {
        struct MappedPayload mi = map_payload("flat_intel.bin", 0);
        struct MappedPayload mk = map_payload("flat_kepler.bin", 1);
        invoke_init_twice(mi.hook);
        invoke_init_twice(mk.hook);
        is_dual = 1;
    } else if (strcmp(mode, "dual_kli") == 0) {
        struct MappedPayload mk = map_payload("flat_kepler_legacy.bin", 1);
        struct MappedPayload mi = map_payload("flat_intel.bin", 0);
        invoke_init_twice(mk.hook);
        invoke_init_twice(mi.hook);
        is_dual = 1;
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }

    if (method_getImplementation(sfMethod) != (IMP)fake_mac1_supportsFamily) {
        fprintf(stderr, "FAIL: shared -[_MTLDevice supportsFamily:] was mutated!\n");
        return 1;
    }
    if (mmImpBefore && method_getImplementation(class_getInstanceMethod(coCls, @selector(setMathMode:))) != mmImpBefore) {
        fprintf(stderr, "FAIL: native setMathMode: IMP was overwritten!\n");
        return 1;
    }
    if (fpImpBefore && method_getImplementation(class_getInstanceMethod(coCls, @selector(setMathFloatingPointFunctions:))) != fpImpBefore) {
        fprintf(stderr, "FAIL: native setMathFloatingPointFunctions: IMP was overwritten!\n");
        return 1;
    }

    const char *env = getenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    const char *env_en = getenv("ANGLE_FEATURE_OVERRIDES_ENABLED");

    BOOL other_mac2 = query_sf(otherDev, TEST_GPU_FAMILY_MAC2, probe);
    BOOL other_mac1 = query_sf(otherDev, TEST_GPU_FAMILY_MAC1, probe);
    if (other_mac2 || !other_mac1) {
        fprintf(stderr, "FAIL: untouched _MTLDevice subclass affected (mac2=%d mac1=%d)\n", other_mac2, other_mac1);
        return 1;
    }

    if (is_dual) {
        BOOL i_mac2 = query_sf(intelDev, TEST_GPU_FAMILY_MAC2, probe);
        BOOL i_mac1 = query_sf(intelDev, TEST_GPU_FAMILY_MAC1, probe);
        BOOL i_a1   = query_sf(intelDev, TEST_GPU_FAMILY_APPLE1, probe);
        BOOL k_mac2 = query_sf(keplerDev, TEST_GPU_FAMILY_MAC2, probe);
        BOOL k_mac1 = query_sf(keplerDev, TEST_GPU_FAMILY_MAC1, probe);
        BOOL k_a1   = query_sf(keplerDev, TEST_GPU_FAMILY_APPLE1, probe);
        printf("mode=%s prog=%s caller=%s intel=%d/%d/%d kepler=%d/%d/%d other=%d/%d env=%s env_en=%s\n",
               mode, prog, argc >= 4 ? argv[3] : "(self)",
               i_mac2, i_mac1, i_a1, k_mac2, k_mac1, k_a1, other_mac2, other_mac1,
               env ? env : "(null)", env_en ? env_en : "(null)");
        return 0;
    }

    BOOL mac2 = query_sf(primaryDev, TEST_GPU_FAMILY_MAC2, probe);
    BOOL mac1 = query_sf(primaryDev, TEST_GPU_FAMILY_MAC1, probe);
    BOOL apple1 = query_sf(primaryDev, TEST_GPU_FAMILY_APPLE1, probe);
    Class coPublic = objc_getClass("MTLCompileOptions");
    id opts = [[coPublic alloc] init];
    BOOL hasMathMode = [opts respondsToSelector:@selector(setMathMode:)];
    BOOL hasMathFp = [opts respondsToSelector:@selector(setMathFloatingPointFunctions:)];
    if (hasMathMode) {
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 0L);
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 2L);
    }
    if (hasMathFp) {
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathFloatingPointFunctions:), 1L);
    }
    printf("mode=%s prog=%s caller=%s mac2=%d mac1=%d apple1=%d other=%d/%d math=%d/%d env=%s env_en=%s\n",
           mode, prog, argc >= 4 ? argv[3] : "(self)", mac2, mac1, apple1, other_mac2, other_mac1,
           hasMathMode, hasMathFp, env ? env : "(null)", env_en ? env_en : "(null)");
    return 0;
}
