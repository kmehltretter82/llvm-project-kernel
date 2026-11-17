// RUN: rm -f %t.tsv
// RUN: %clang_analyze_cc1 -DPASS_CPU_CLASSES=1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationLifecycle \
// RUN:   -analyzer-config alpha.qemu.MigrationLifecycle:DumpClassCountManifest=%t.tsv \
// RUN:   -verify=classes %s
// RUN: %clang_analyze_cc1 -DPASS_CPU_IMPLICATIONS=1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationLifecycle \
// RUN:   -analyzer-config alpha.qemu.MigrationLifecycle:DumpClassCountManifest=%t.tsv \
// RUN:   -verify=implications %s
// RUN: %clang_analyze_cc1 -DPASS_VMSTATE_GOOD_PARENT=1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationLifecycle \
// RUN:   -analyzer-config alpha.qemu.MigrationLifecycle:ClassCountManifest=%t.tsv \
// RUN:   -verify=parent %s
// RUN: %clang_analyze_cc1 -DPASS_VMSTATE_BAD_COMMIT=1 \
// RUN:   -analyzer-checker=alpha.qemu.MigrationLifecycle \
// RUN:   -analyzer-config alpha.qemu.MigrationLifecycle:ClassCountManifest=%t.tsv \
// RUN:   -verify=bad %s

typedef unsigned long size_t;
typedef int bool;
#define NULL ((void *)0)

typedef struct Object Object;

enum ArmFeatures {
  ARM_FEATURE_V6,
  ARM_FEATURE_V7,
  ARM_FEATURE_V8,
  ARM_FEATURE_M,
  ARM_FEATURE_PMSA,
};

typedef struct CPUARMState {
  struct { unsigned int rnr[2]; } pmsav7;
} CPUARMState;

typedef struct ArchCPU {
  CPUARMState env;
  unsigned int pmsav7_dregion;
} ARMCPU;

bool arm_feature(CPUARMState *env, int feat);
void set_feature(CPUARMState *env, int feat);

#ifdef PASS_CPU_CLASSES
// classes-no-diagnostics
typedef struct ARMCPUInfo {
  const char *name;
  void (*initfn)(Object *obj);
} ARMCPUInfo;

static void cortex_m0_initfn(Object *obj) {
  ARMCPU *cpu = (ARMCPU *)obj;
  set_feature(&cpu->env, ARM_FEATURE_V6);
  set_feature(&cpu->env, ARM_FEATURE_M);
}

static void cortex_m3_initfn(Object *obj) {
  ARMCPU *cpu = (ARMCPU *)obj;
  set_feature(&cpu->env, ARM_FEATURE_V7);
  set_feature(&cpu->env, ARM_FEATURE_M);
  cpu->pmsav7_dregion = 8;
}

static const ARMCPUInfo arm_v7m_cpus[] = {
  { .name = "cortex-m0", .initfn = cortex_m0_initfn },
  { .name = "cortex-m3", .initfn = cortex_m3_initfn },
};
#endif

#ifdef PASS_CPU_IMPLICATIONS
// implications-no-diagnostics
static void arm_cpu_propagate_feature_implications(ARMCPU *cpu) {
  if (arm_feature(&cpu->env, ARM_FEATURE_M)) {
    set_feature(&cpu->env, ARM_FEATURE_PMSA);
  }
}
#endif

#if defined(PASS_VMSTATE_GOOD_PARENT) || defined(PASS_VMSTATE_BAD_COMMIT)
enum VMStateFlags {
  VMS_NO_STATE = 0x080,
  VMS_MUST_EXIST = 0x1000,
  VMS_END = 0x20000,
};

typedef struct VMStateDescription VMStateDescription;
typedef struct VMStateField {
  const char *name;
  unsigned flags;
  bool (*field_exists)(void *opaque, int version_id);
} VMStateField;

struct VMStateDescription {
  const char *name;
  int version_id;
  bool (*needed)(void *opaque);
  const VMStateField *fields;
};

static bool pmsav7_rgnr_vmstate_validate(void *opaque, int version_id) {
  ARMCPU *cpu = opaque;
  return cpu->env.pmsav7.rnr[0] < cpu->pmsav7_dregion;
}
#endif

#ifdef PASS_VMSTATE_GOOD_PARENT
// parent-no-diagnostics
static bool pmsav7_needed(void *opaque) {
  ARMCPU *cpu = opaque;
  return arm_feature(&cpu->env, ARM_FEATURE_PMSA) &&
         arm_feature(&cpu->env, ARM_FEATURE_V7) &&
         !arm_feature(&cpu->env, ARM_FEATURE_V8);
}

static const VMStateDescription vmstate_pmsav7 = {
  .name = "cpu/pmsav7",
  .version_id = 1,
  .needed = pmsav7_needed,
  .fields = (const VMStateField[]) {
    { .name = "rgnr is valid", .field_exists = pmsav7_rgnr_vmstate_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};
#endif

#ifdef PASS_VMSTATE_BAD_COMMIT
static bool pmsav7_needed(void *opaque) {
  ARMCPU *cpu = opaque;
  return arm_feature(&cpu->env, ARM_FEATURE_PMSA) &&
         (arm_feature(&cpu->env, ARM_FEATURE_V7) ||
          arm_feature(&cpu->env, ARM_FEATURE_M)) &&
         !arm_feature(&cpu->env, ARM_FEATURE_V8);
}

static const VMStateDescription vmstate_pmsav7 = {
  .name = "cpu/pmsav7",
  .version_id = 1,
  .needed = pmsav7_needed,
  .fields = (const VMStateField[]) {
    // bad-warning@+1 {{VMStateDescription 'cpu/pmsav7' validator 'pmsav7_rgnr_vmstate_validate' ("rgnr is valid") requires 'cpu->env.pmsav7.rnr[0] < cpu->pmsav7_dregion', which is unsatisfiable when 'pmsav7_dregion' is 0 (class 'cortex-m0' in 'cortex_m0_initfn' leaves 'pmsav7_dregion == 0' while satisfying 'pmsav7_needed()')}}
    { .name = "rgnr is valid", .field_exists = pmsav7_rgnr_vmstate_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};
#endif
