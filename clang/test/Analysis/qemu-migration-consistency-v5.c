// RUN: rm -f %t.tsv
// RUN: %clang_analyze_cc1 -DBASELINE_BUILD=1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationConsistency \
// RUN:   -analyzer-config alpha.qemu.MigrationConsistency:DumpSchemaManifest=%t.tsv \
// RUN:   -verify=baseline %s
// RUN: %clang_analyze_cc1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationConsistency \
// RUN:   -analyzer-config alpha.qemu.MigrationConsistency:BaselineSchemaManifest=%t.tsv \
// RUN:   -analyzer-config alpha.qemu.MigrationConsistency:EnableMissingVMSDDiagnostics=true \
// RUN:   -verify=v5 %s

typedef __SIZE_TYPE__ size_t;
typedef __UINT8_TYPE__ uint8_t;
typedef __UINT16_TYPE__ uint16_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __UINT64_TYPE__ uint64_t;

typedef struct QEMUFile QEMUFile;
typedef struct VMStateField VMStateField;

typedef struct VMStateInfo {
  const char *name;
  int (*get)(QEMUFile *, void *, size_t, const VMStateField *);
  int (*put)(QEMUFile *, void *, size_t, const VMStateField *);
} VMStateInfo;

extern const VMStateInfo vmstate_info_uint16;
extern const VMStateInfo vmstate_info_uint32;

struct VMStateField {
  const char *name;
  const char *err_hint;
  size_t offset;
  size_t size;
  size_t start;
  int num;
  size_t num_offset;
  size_t size_offset;
  const VMStateInfo *info;
  unsigned int flags;
  const struct VMStateDescription *vmsd;
  int version_id;
  int struct_version_id;
  _Bool (*field_exists)(void *, int);
};

typedef struct VMStateDescription {
  const char *name;
  int unmigratable;
  int early_setup;
  int version_id;
  int minimum_version_id;
  int (*pre_load)(void *);
  int (*pre_load_errp)(void *, void **);
  int (*post_load)(void *, int);
  const VMStateField *fields;
} VMStateDescription;

#define VMS_SINGLE 0x001
#define VMS_ARRAY  0x004
#define VMS_END    0x20000

// ---------------------------------------------------------------------------
// 1. Part 2.3(a): Narrower / wider integer VMState width vs struct member
// ---------------------------------------------------------------------------

typedef struct WidthState {
  uint32_t wide_member;
  uint16_t narrow_member;
  uint32_t exact_member;
} WidthState;

#ifndef BASELINE_BUILD
static const VMStateDescription vmstate_width_bugs = {
    .name = "width-bugs",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields =
        (const VMStateField[]){
            {
                .name = "wide_member",
                .offset = __builtin_offsetof(WidthState, wide_member), // v5-warning {{[qemu.migration-integer-width-mismatch] integer member 'wide_member' (size 4 bytes) in VMStateDescription 'vmstate_width_bugs' is migrated with narrower VMState width (2 bytes)}}
                .size = sizeof(uint16_t),
                .info = &vmstate_info_uint16,
                .flags = VMS_SINGLE,
            },
            {
                .name = "narrow_member",
                .offset = __builtin_offsetof(WidthState, narrow_member), // v5-warning {{[qemu.migration-integer-width-mismatch] integer member 'narrow_member' (size 2 bytes) in VMStateDescription 'vmstate_width_bugs' is migrated with wider VMState width (4 bytes)}}
                .size = sizeof(uint32_t),
                .info = &vmstate_info_uint32,
                .flags = VMS_SINGLE,
            },
            {
                .name = "exact_member",
                .offset = __builtin_offsetof(WidthState, exact_member),
                .size = sizeof(uint32_t),
                .info = &vmstate_info_uint32,
                .flags = VMS_SINGLE,
            },
            {.flags = VMS_END},
        },
};
#endif

// ---------------------------------------------------------------------------
// 2. Part 2.3(b): Schema diff vs baseline release (resized, reordered, safe)
// ---------------------------------------------------------------------------

#ifdef BASELINE_BUILD
// baseline-no-diagnostics
#define SMC_R_MAX 64
#else
#define SMC_R_MAX 192
#endif

typedef struct AspeedSMC {
  uint32_t regs[SMC_R_MAX];
  uint32_t ctrl;
} AspeedSMC;

// Models the real master regression in hw/ssi/aspeed_smc.c (29139270d8):
// version_id bumped 3 -> 4, but minimum_version_id set to 2 (<= 3!) while
// regs[] grew from 64 to 192!
static const VMStateDescription vmstate_aspeed_smc_like = {
    .name = "aspeed.smc",
#ifdef BASELINE_BUILD
    .version_id = 3,
    .minimum_version_id = 1,
#else
    .version_id = 4,
    .minimum_version_id = 2,
#endif
    .fields =
        (const VMStateField[]){
            {
                .name = "regs",
                .offset = __builtin_offsetof(AspeedSMC, regs),
                .size = sizeof(uint32_t),
                .num = SMC_R_MAX,
                .info = &vmstate_info_uint32,
                .flags = VMS_ARRAY,
            }, // v5-warning@-7 {{[qemu.migration-schema-compat] VMStateDescription 'aspeed.smc' (version 4, minimum_version_id 2) claims compatibility with baseline version 3, but field 'regs' changed wire layout from 64x4 bytes to 192x4 bytes without raising minimum_version_id above 3}}
            {.flags = VMS_END},
        },
};

// Reordered / removed field without raising minimum_version_id:
typedef struct ReorderState {
  uint32_t a;
  uint32_t b;
  uint32_t c;
} ReorderState;

static const VMStateDescription vmstate_reordered = {
    .name = "reordered-dev",
    .version_id = 2,
    .minimum_version_id = 1,
    .fields =
        (const VMStateField[]){
#ifdef BASELINE_BUILD
            {.name = "a", .offset = __builtin_offsetof(ReorderState, a), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE},
            {.name = "b", .offset = __builtin_offsetof(ReorderState, b), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE},
#else
            {.name = "b", .offset = __builtin_offsetof(ReorderState, b), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE}, // v5-warning {{[qemu.migration-schema-compat] VMStateDescription 'reordered-dev' (version 2, minimum_version_id 1) claims compatibility with baseline version 2, but field 'b' appears where baseline version 2 expects 'a'}}
            {.name = "a", .offset = __builtin_offsetof(ReorderState, a), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE},
#endif
            {.flags = VMS_END},
        },
};

// Cleanly versioned addition (version_id = 3 > baseline 2) and incompatible bump
// (minimum_version_id = 4 > baseline 3) must NOT warn!
static const VMStateDescription vmstate_clean_append = {
    .name = "clean-append",
#ifdef BASELINE_BUILD
    .version_id = 2,
    .minimum_version_id = 1,
#else
    .version_id = 3,
    .minimum_version_id = 1,
#endif
    .fields =
        (const VMStateField[]){
            {.name = "a", .offset = __builtin_offsetof(ReorderState, a), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE},
#ifndef BASELINE_BUILD
            {.name = "c", .offset = __builtin_offsetof(ReorderState, c), .size = 4, .info = &vmstate_info_uint32, .flags = VMS_SINGLE, .version_id = 3},
#endif
            {.flags = VMS_END},
        },
};

// ---------------------------------------------------------------------------
// 3. Part 2.3(c): Device with guest-writable MMIO state and no dc->vmsd
// ---------------------------------------------------------------------------

#ifndef BASELINE_BUILD
typedef struct MemoryRegionOps {
  uint64_t (*read)(void *, uint64_t, unsigned);
  void (*write)(void *, uint64_t, uint64_t, unsigned);
} MemoryRegionOps;

typedef struct DeviceClass {
  const VMStateDescription *vmsd;
  _Bool user_creatable;
} DeviceClass;

typedef struct TypeInfo {
  const char *name;
  const char *parent;
  size_t instance_size;
  _Bool abstract;
  void (*class_init)(void *, const void *);
} TypeInfo;

typedef struct NoVmsdState {
  uint32_t latched_cfg;
} NoVmsdState;

static void no_vmsd_write(void *opaque, uint64_t addr, uint64_t val, unsigned sz) {
  NoVmsdState *s = opaque;
  s->latched_cfg = (uint32_t)val;
}

static const MemoryRegionOps no_vmsd_ops = {.write = no_vmsd_write};

static void no_vmsd_class_init(void *klass, const void *data) {
  DeviceClass *dc = klass;
  dc->user_creatable = 1;
}

static const TypeInfo no_vmsd_info = { // v5-warning {{[qemu.migration-missing-vmsd] device 'my-unmigrated-dev' ('NoVmsdState') mutates guest-writable state ('latched_cfg') in an MMIO write callback but sets no dc->vmsd in 'no_vmsd_class_init'}}
    .name = "my-unmigrated-dev",
    .parent = "sys-bus-device",
    .instance_size = sizeof(NoVmsdState),
    .class_init = no_vmsd_class_init,
};

typedef struct HasVmsdState {
  uint32_t reg;
} HasVmsdState;

static void has_vmsd_write(void *opaque, uint64_t addr, uint64_t val, unsigned sz) {
  HasVmsdState *s = opaque;
  s->reg = (uint32_t)val;
}
static const MemoryRegionOps has_vmsd_ops = {.write = has_vmsd_write};
static const VMStateDescription vmstate_has = {
    .name = "has-vmsd",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]){{.flags = VMS_END}},
};
static void has_vmsd_class_init(void *klass, const void *data) {
  DeviceClass *dc = klass;
  dc->vmsd = &vmstate_has;
}
static const TypeInfo has_vmsd_info = { // no-warning
    .name = "my-migrated-dev",
    .parent = "sys-bus-device",
    .instance_size = sizeof(HasVmsdState),
    .class_init = has_vmsd_class_init,
};
#endif
