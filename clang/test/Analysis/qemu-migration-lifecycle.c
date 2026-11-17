// RUN: %clang_analyze_cc1 -analyzer-checker=alpha.qemu.MigrationLifecycle -verify %s

typedef unsigned long size_t;
typedef int bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#define offsetof(t, m) __builtin_offsetof(t, m)

typedef struct Object Object;
typedef struct DeviceState DeviceState;
typedef struct PCIDevice PCIDevice;
typedef struct Error Error;
typedef struct MemoryRegion { int dummy; } MemoryRegion;
typedef struct ptimer_state ptimer_state;
typedef struct QEMUTimer QEMUTimer;

enum VMStateFlags {
  VMS_SINGLE = 0x001,
  VMS_POINTER = 0x002,
  VMS_ARRAY = 0x004,
  VMS_STRUCT = 0x008,
  VMS_VARRAY = 0x010,
  VMS_NO_STATE = 0x080,
  VMS_MUST_EXIST = 0x1000,
  VMS_END = 0x20000,
};

typedef struct VMStateDescription VMStateDescription;

typedef struct VMStateField {
  const char *name;
  size_t offset;
  size_t size;
  int num;
  int version_id;
  unsigned flags;
  const VMStateDescription *vmsd;
  bool (*field_exists)(void *opaque, int version_id);
} VMStateField;

struct VMStateDescription {
  const char *name;
  int unmigratable;
  int version_id;
  int minimum_version_id;
  int (*post_load)(void *opaque, int version_id);
  bool (*needed)(void *opaque);
  const VMStateField *fields;
  const VMStateDescription *const *subsections;
};

void *g_malloc0(size_t sz);
void *qemu_memalign(size_t alignment, size_t size);
size_t qemu_real_host_page_size(void);
void memory_region_init_ram_device_ptr(MemoryRegion *mr, Object *owner,
                                       const char *name, unsigned long size,
                                       void *ptr);
void vmstate_register_ram(MemoryRegion *mr, DeviceState *dev);
ptimer_state *ptimer_init(void);
bool qdev_realize(DeviceState *dev, void *bus, Error **errp);
bool timer_pending(QEMUTimer *ts);
void msix_vector_use(PCIDevice *dev, unsigned vector);
void msix_vector_unuse(PCIDevice *dev, unsigned vector);
bool msix_present(PCIDevice *dev);

// === Rule 1: Conditional pointer field (103 shape) ===
typedef struct WdtState {
  ptimer_state *timer;
  ptimer_state *itimer;
  ptimer_state *guarded_timer;
  bool pretimeout_support;
} WdtState;

static bool wdt_has_guarded(void *opaque, int v) {
  WdtState *s = opaque;
  return s->pretimeout_support;
}

static void wdt_realize(DeviceState *dev, Error **errp) {
  WdtState *s = (WdtState *)dev;
  s->timer = ptimer_init();
  if (s->pretimeout_support) {
    s->itimer = ptimer_init();
    s->guarded_timer = ptimer_init();
  }
}

static const VMStateDescription vmstate_ptimer = { .name = "ptimer" };

static const VMStateDescription vmstate_wdt_bad = {
  .name = "imx2.wdt",
  .version_id = 1,
  .fields = (const VMStateField[]) {
    { .name = "timer", .offset = offsetof(WdtState, timer), .version_id = 1, .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_ptimer },
    // expected-warning@+1 {{VMStateDescription 'imx2.wdt' unconditionally migrates VMS_POINTER field 'itimer'}}
    { .name = "itimer", .offset = offsetof(WdtState, itimer), .version_id = 1, .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_ptimer },
    { .name = "guarded", .offset = offsetof(WdtState, guarded_timer), .version_id = 1, .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_ptimer, .field_exists = wdt_has_guarded },
    { .flags = VMS_END }
  }
};

// Negative control: version_id = 0 (< field version_id 1), so itimer is inactive.
static const VMStateDescription vmstate_wdt_v0_inactive = {
  .name = "imx2.wdt.v0",
  .version_id = 0,
  .fields = (const VMStateField[]) {
    { .name = "itimer", .offset = offsetof(WdtState, itimer), .version_id = 1, .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_ptimer },
    { .flags = VMS_END }
  }
};

// === Rule 2: Partial struct array realization (105 shape) ===
typedef struct SubSerial { int x; } SubSerial;
static const VMStateDescription vmstate_sub_serial = { .name = "serial" };

typedef struct MultiSerialState {
  SubSerial state[4];
  SubSerial all_state[4];
  int nports;
} MultiSerialState;

static void multi_serial_realize(DeviceState *dev, Error **errp) {
  MultiSerialState *pci = (MultiSerialState *)dev;
  for (int i = 0; i < pci->nports; i++) {
    SubSerial *s = pci->state + i;
    qdev_realize((DeviceState *)s, NULL, errp);
  }
  for (int j = 0; j < 4; j++) {
    qdev_realize((DeviceState *)&pci->all_state[j], NULL, errp);
  }
}

static const VMStateDescription vmstate_multi_serial = {
  .name = "pci-serial-multi",
  .version_id = 1,
  .fields = (const VMStateField[]) {
    // expected-warning@+1 {{VMStateDescription 'pci-serial-multi' unconditionally saves 4 elements of struct array 'state'}}
    { .name = "state", .offset = offsetof(MultiSerialState, state), .num = 4, .flags = VMS_STRUCT | VMS_ARRAY, .vmsd = &vmstate_sub_serial },
    { .name = "all_state", .offset = offsetof(MultiSerialState, all_state), .num = 4, .flags = VMS_STRUCT | VMS_ARRAY, .vmsd = &vmstate_sub_serial },
    { .flags = VMS_END }
  }
};

// === Rule 3: Sub-page RAM pointer (104 shape) ===
typedef struct AtmegaState {
  MemoryRegion sram_io;
  MemoryRegion safe_ppi;
} AtmegaState;

static void atmega_realize(DeviceState *dev, Error **errp) {
  AtmegaState *s = (AtmegaState *)dev;
  int sram_io_size = 1024 - 256;
  void *mem = g_malloc0(sram_io_size);
  // expected-warning@+1 {{memory_region_init_ram_device_ptr() initializes a RAMBlock}}
  memory_region_init_ram_device_ptr(&s->sram_io, (Object *)dev, "sram-as-io", sram_io_size, mem);
  vmstate_register_ram(&s->sram_io, dev);
}

static void safe_ppi_realize(DeviceState *dev, Error **errp) {
  AtmegaState *s = (AtmegaState *)dev;
  size_t hps = qemu_real_host_page_size();
  void *buf = qemu_memalign(hps, 4096);
  memory_region_init_ram_device_ptr(&s->safe_ppi, (Object *)dev, "ppi", 1024, buf);
  vmstate_register_ram(&s->safe_ppi, dev);
}

// === Rule 4: post_load optional capability (106 shape) ===
typedef struct XHCIIntr { bool msix_used; } XHCIIntr;
typedef struct XHCIState {
  XHCIIntr intr[4];
  int numintrs;
} XHCIState;

static int xhci_post_load_bad(void *opaque, int version_id) {
  XHCIState *s = opaque;
  PCIDevice *pci_dev = (PCIDevice *)s;
  for (int i = 0; i < s->numintrs; i++) {
    if (s->intr[i].msix_used) {
      // expected-warning@+1 {{post_load path 'xhci_post_load_bad' (VMStateDescription 'xhci-bad') calls MSI-X helper 'msix_vector_use()'}}
      msix_vector_use(pci_dev, i);
    } else {
      // expected-warning@+1 {{post_load path 'xhci_post_load_bad' (VMStateDescription 'xhci-bad') calls MSI-X helper 'msix_vector_unuse()'}}
      msix_vector_unuse(pci_dev, i);
    }
  }
  return 0;
}

static int xhci_post_load_good(void *opaque, int version_id) {
  XHCIState *s = opaque;
  PCIDevice *pci_dev = (PCIDevice *)s;
  if (!msix_present(pci_dev)) {
    return 0;
  }
  for (int i = 0; i < s->numintrs; i++) {
    msix_vector_use(pci_dev, i);
  }
  return 0;
}

static const VMStateDescription vmstate_xhci_bad = {
  .name = "xhci-bad",
  .post_load = xhci_post_load_bad,
};

static const VMStateDescription vmstate_xhci_good = {
  .name = "xhci-good",
  .post_load = xhci_post_load_good,
};

// Local bool capability guard negative control (intel-hda / vfio-cpr pattern)
static int xhci_post_load_local_bool(void *opaque, int version_id) {
  XHCIState *s = opaque;
  PCIDevice *pci_dev = (PCIDevice *)s;
  bool has_msix = msix_present(pci_dev);
  if (has_msix) {
    msix_vector_use(pci_dev, 0);
  }
  return 0;
}

static const VMStateDescription vmstate_xhci_local_bool = {
  .name = "xhci-local-bool",
  .post_load = xhci_post_load_local_bool,
};

// Sub-object loop timer allocation negative control (arm_mptimer pattern)
typedef struct SubTimer { ptimer_state *timer; } SubTimer;
typedef struct MPTimerState { SubTimer block[4]; int num_cpu; } MPTimerState;

static void mp_timer_realize(DeviceState *dev, Error **errp) {
  MPTimerState *s = (MPTimerState *)dev;
  for (int i = 0; i < s->num_cpu; i++) {
    s->block[i].timer = ptimer_init();
  }
}

static const VMStateDescription vmstate_sub_timer = {
  .name = "sub-timer",
  .version_id = 1,
  .fields = (const VMStateField[]) {
    { .name = "timer", .offset = offsetof(SubTimer, timer), .version_id = 1, .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_ptimer },
    { .flags = VMS_END }
  }
};

// === Rule 5: Unsatisfiable VMSTATE_VALIDATE against zero class count (102 shape) ===
enum ArmFeatures {
  ARM_FEATURE_V6,
  ARM_FEATURE_V7,
  ARM_FEATURE_V8,
  ARM_FEATURE_M,
  ARM_FEATURE_PMSA,
  ARM_FEATURE_M_SECURITY,
};

typedef struct CPUARMState {
  struct { unsigned int rnr[2]; } pmsav7;
  struct { unsigned int rnr; } sau;
} CPUARMState;

typedef struct ArchCPU {
  CPUARMState env;
  unsigned int pmsav7_dregion;
  unsigned int sau_sregion;
} ARMCPU;

bool arm_feature(CPUARMState *env, int feat);
void set_feature(CPUARMState *env, int feat);

typedef struct ARMCPUInfo {
  const char *name;
  void (*initfn)(Object *obj);
} ARMCPUInfo;

static void arm_cpu_propagate_feature_implications(ARMCPU *cpu) {
  if (arm_feature(&cpu->env, ARM_FEATURE_M)) {
    set_feature(&cpu->env, ARM_FEATURE_PMSA);
  }
}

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

static void cortex_m33_initfn(Object *obj) {
  ARMCPU *cpu = (ARMCPU *)obj;
  set_feature(&cpu->env, ARM_FEATURE_V8);
  set_feature(&cpu->env, ARM_FEATURE_M);
  set_feature(&cpu->env, ARM_FEATURE_M_SECURITY);
  cpu->pmsav7_dregion = 16;
  cpu->sau_sregion = 8;
}

static const ARMCPUInfo test_arm_cpus[] = {
  { .name = "cortex-m0", .initfn = cortex_m0_initfn },
  { .name = "cortex-m3", .initfn = cortex_m3_initfn },
  { .name = "cortex-m33", .initfn = cortex_m33_initfn },
};

static bool pmsav7_needed_bad(void *opaque) {
  ARMCPU *cpu = opaque;
  return arm_feature(&cpu->env, ARM_FEATURE_PMSA) &&
         (arm_feature(&cpu->env, ARM_FEATURE_V7) ||
          arm_feature(&cpu->env, ARM_FEATURE_M)) &&
         !arm_feature(&cpu->env, ARM_FEATURE_V8);
}

static bool pmsav7_needed_guarded(void *opaque) {
  ARMCPU *cpu = opaque;
  return cpu->pmsav7_dregion > 0 &&
         arm_feature(&cpu->env, ARM_FEATURE_PMSA);
}

static bool pmsav7_rgnr_vmstate_validate(void *opaque, int version_id) {
  ARMCPU *cpu = opaque;
  return cpu->env.pmsav7.rnr[0] < cpu->pmsav7_dregion;
}

static bool m_security_needed(void *opaque) {
  ARMCPU *cpu = opaque;
  return arm_feature(&cpu->env, ARM_FEATURE_M_SECURITY);
}

static bool sau_rnr_vmstate_validate(void *opaque, int version_id) {
  ARMCPU *cpu = opaque;
  return cpu->env.sau.rnr < cpu->sau_sregion;
}

static bool aer_lte_validate(void *opaque, int version_id) {
  ARMCPU *cpu = opaque;
  return cpu->env.pmsav7.rnr[0] <= cpu->pmsav7_dregion;
}

static const VMStateDescription vmstate_pmsav7_bad = {
  .name = "cpu/pmsav7",
  .version_id = 1,
  .needed = pmsav7_needed_bad,
  .fields = (const VMStateField[]) {
    // expected-warning@+1 {{VMStateDescription 'cpu/pmsav7' validator 'pmsav7_rgnr_vmstate_validate' ("rgnr is valid") requires 'cpu->env.pmsav7.rnr[0] < cpu->pmsav7_dregion', which is unsatisfiable when 'pmsav7_dregion' is 0 (class 'cortex-m0'}}
    { .name = "rgnr is valid", .field_exists = pmsav7_rgnr_vmstate_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};

// Negative control 1: .needed checks pmsav7_dregion > 0.
static const VMStateDescription vmstate_pmsav7_guarded = {
  .name = "cpu/pmsav7-guarded",
  .version_id = 1,
  .needed = pmsav7_needed_guarded,
  .fields = (const VMStateField[]) {
    { .name = "rgnr is valid", .field_exists = pmsav7_rgnr_vmstate_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};

// Negative control 2: every ARM_FEATURE_M_SECURITY CPU sets sau_sregion > 0.
static const VMStateDescription vmstate_m_security_ok = {
  .name = "cpu/m-security",
  .version_id = 1,
  .needed = m_security_needed,
  .fields = (const VMStateField[]) {
    { .name = "SAU_RNR is valid", .field_exists = sau_rnr_vmstate_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};

// Negative control 3: <= is satisfiable at 0 (0 <= 0 is true).
static const VMStateDescription vmstate_aer_lte_ok = {
  .name = "PCIE_AER_ERROR_LOG",
  .version_id = 1,
  .fields = (const VMStateField[]) {
    { .name = "log_num <= log_max", .field_exists = aer_lte_validate, .flags = VMS_MUST_EXIST | VMS_NO_STATE },
    { .flags = VMS_END }
  }
};
