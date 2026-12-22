//
//  test_harness.m
//  RestrictEvents
//
//  Copyright © 2026 cook0001. All rights reserved.
//  SPDX-License-Identifier: BSD-3-Clause
//

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <mach-o/dyld.h>

static BOOL fake_mac1_supportsFamily(id self, SEL _cmd, MTLGPUFamily family) {
    (void)self; (void)_cmd;
    // Simulate a true MTLGPUFamilyMac1 GPU (supports Mac1 + Common1/2, NOT Mac2 or Apple1)
    return (family == MTLGPUFamilyMac1 || family == MTLGPUFamilyCommon1 || family == MTLGPUFamilyCommon2);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <intel|kepler|kepler_legacy> <progname> [caller_dylib]\n", argv[0]);
        return 2;
    }
    int is_kepler = (strcmp(argv[1], "kepler") == 0 || strcmp(argv[1], "kepler_legacy") == 0);
    int is_kepler_legacy = (strcmp(argv[1], "kepler_legacy") == 0);
    setprogname(argv[2]);

    // Replace -[_MTLDevice supportsFamily:] with our Mac1 simulator BEFORE payload runs
    Class mtlDevCls = objc_getClass("_MTLDevice");
    Method sfMethod = class_getInstanceMethod(mtlDevCls, @selector(supportsFamily:));
    IMP realMac2Imp = method_setImplementation(sfMethod, (IMP)fake_mac1_supportsFamily);
    (void)realMac2Imp;

    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if ([dev supportsFamily:MTLGPUFamilyMac2]) {
        fprintf(stderr, "FAIL: Mac1 simulator returned YES for Mac2 before hook!\n");
        return 1;
    }

    const char *blob_path = is_kepler_legacy ? "flat_kepler_legacy.bin" : (is_kepler ? "flat_kepler.bin" : "flat_intel.bin");
    FILE *f = fopen(blob_path, "rb");
    if (!f) { perror(blob_path); return 1; }
    fseek(f, 0, SEEK_END);
    size_t blob_sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);

    // Allocate 64KB buffer:
    // +0x0000: simulated initWithAcceleratorPort: (hook site)
    // +0x1000: cave payload (flat_unified.bin)
    // +0x3000: simulated driver stubs (movabs $addr, %rax; jmp *%rax)
    uint8_t *buf = mmap(NULL, 0x10000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) { perror("mmap"); return 1; }
    memset(buf, 0x90, 0x10000);

    // Build simulated stub helper at buf + off: 48 b8 <imm64> ff e0 (12 bytes)
    #define WRITE_STUB(off, fnptr) do { \
        uint8_t *p = buf + (off); \
        p[0] = 0x48; p[1] = 0xb8; \
        uint64_t v = (uint64_t)(uintptr_t)(fnptr); \
        memcpy(p + 2, &v, 8); \
        p[10] = 0xff; p[11] = 0xe0; \
    } while (0)

    WRITE_STUB(0x3000, &dlsym);
    WRITE_STUB(0x3020, &_dyld_image_count);
    WRITE_STUB(0x3040, &_dyld_get_image_header);
    WRITE_STUB(0x3060, &_dyld_get_image_name);

    // Copy blob into cave at +0x1000
    fread(buf + 0x1000, 1, blob_sz, f);
    fclose(f);

    // Build simulated initWithAcceleratorPort: at +0x0100:
    // Original prologue:
    //   Intel (5B):  55 48 89 e5 53      (push %rbp; mov %rsp,%rbp; push %rbx)
    //   Kepler (6B): 55 48 89 e5 41 57   (push %rbp; mov %rsp,%rbp; push %r15)
    // Body returns rdi ^ rsi ^ rdx + 0x42 to verify all 3 arg regs + stack frame preserved!
    //   48 89 f8       mov %rdi, %rax
    //   48 31 f0       xor %rsi, %rax
    //   48 31 d0       xor %rdx, %rax
    //   48 83 c0 42    add $0x42, %rax
    //   (pop %rbx or pop %r15)
    //   5d             pop %rbp
    //   c3             ret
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
    // Patch hook site with jmp +0x1000 (+ nop for Kepler)
    hook[0] = 0xe9;
    int32_t jmp_to_cave = (int32_t)(0x1000 - (0x0100 + 5));
    memcpy(hook + 1, &jmp_to_cave, 4);
    if (is_kepler) hook[5] = 0x90;

    // Body at hook + hook_len
    uint8_t *body = hook + hook_len;
    uint8_t code[] = { 0x48, 0x89, 0xf8, 0x48, 0x31, 0xf0, 0x48, 0x31, 0xd0, 0x48, 0x83, 0xc0, 0x42 };
    memcpy(body, code, sizeof(code));
    body += sizeof(code);
    if (is_kepler) { *body++ = 0x41; *body++ = 0x5f; } // pop %r15
    else { *body++ = 0x5b; } // pop %rbx
    *body++ = 0x5d; // pop %rbp
    *body++ = 0xc3; // ret

    // Patch trampoline displaced prologue (+0x0b), jmp-back disp (+0x12), and AngleDriverDesc (+0x18)
    uint8_t *cave = buf + 0x1000;
    memcpy(cave + 0x0b, displaced, 6);
    int32_t jmp_back = (int32_t)((0x0100 + hook_len) - (0x1000 + 0x16));
    memcpy(cave + 0x12, &jmp_back, 4);

    int32_t desc[4] = { 0, 0, 0, 0 };
    if (is_kepler) {
        desc[1] = 0x3020 - 0x1000; // dyld_image_count
        desc[2] = 0x3040 - 0x1000; // dyld_get_image_header
        desc[3] = 0x3060 - 0x1000; // dyld_get_image_name
    } else {
        desc[0] = 0x3000 - 0x1000; // dlsym
    }
    memcpy(cave + 0x18, desc, sizeof(desc));

    // Call simulated initWithAcceleratorPort: TWICE (testing idempotency, once-only setenv, and arg preservation)
    typedef uint64_t (*init_fn)(uint64_t, uint64_t, uint64_t);
    init_fn fn = (init_fn)hook;
    uint64_t r1 = fn(0x1111222233334444ULL, 0x5555666677778888ULL, 0x12345678ULL);
    const char *env_after_first = getenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    const char *env_en_after_first = getenv("ANGLE_FEATURE_OVERRIDES_ENABLED");
    char *saved_env = env_after_first ? strdup(env_after_first) : NULL;
    char *saved_env_en = env_en_after_first ? strdup(env_en_after_first) : NULL;
    // Clear env between call 1 and call 2 to confirm setenv is not re-invoked after installation
    unsetenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    unsetenv("ANGLE_FEATURE_OVERRIDES_ENABLED");
    uint64_t r2 = fn(0x1111222233334444ULL, 0x5555666677778888ULL, 0x12345678ULL);
    if (getenv("ANGLE_FEATURE_OVERRIDES_DISABLED") != NULL || getenv("ANGLE_FEATURE_OVERRIDES_ENABLED") != NULL) {
        fprintf(stderr, "FAIL: setenv ran again on second initWithAcceleratorPort: call!\n");
        return 1;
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
        return 1;
    }

    const char *env = getenv("ANGLE_FEATURE_OVERRIDES_DISABLED");
    const char *env_en = getenv("ANGLE_FEATURE_OVERRIDES_ENABLED");
    BOOL mac2 = [dev supportsFamily:MTLGPUFamilyMac2];
    BOOL mac1 = [dev supportsFamily:MTLGPUFamilyMac1];
    BOOL apple1 = [dev supportsFamily:MTLGPUFamilyApple1];
    if (argc >= 4) {
        void *ch = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
        if (!ch) { fprintf(stderr, "dlopen(%s) failed: %s\n", argv[3], dlerror()); return 1; }
        typedef BOOL (*probe_fn)(id<MTLDevice>, MTLGPUFamily);
        probe_fn probe = (probe_fn)dlsym(ch, "probe_supports_family");
        if (!probe) { fprintf(stderr, "missing probe_supports_family in %s\n", argv[3]); return 1; }
        mac2 = probe(dev, MTLGPUFamilyMac2);
        mac1 = probe(dev, MTLGPUFamilyMac1);
        apple1 = probe(dev, MTLGPUFamilyApple1);
    }
    MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
    BOOL hasMathMode = [opts respondsToSelector:@selector(setMathMode:)];
    BOOL hasMathFp = [opts respondsToSelector:@selector(setMathFloatingPointFunctions:)];
    if (hasMathMode) {
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 0L);
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathMode:), 2L);
    }
    if (hasMathFp) {
        ((void (*)(id, SEL, long))objc_msgSend)(opts, @selector(setMathFloatingPointFunctions:), 1L);
    }
    printf("mode=%s prog=%s caller=%s mac2=%d mac1=%d apple1=%d math=%d/%d env=%s env_en=%s\n",
           argv[1], argv[2], argc >= 4 ? argv[3] : "(self)", mac2, mac1, apple1,
           hasMathMode, hasMathFp, env ? env : "(null)", env_en ? env_en : "(null)");
    return 0;
}
