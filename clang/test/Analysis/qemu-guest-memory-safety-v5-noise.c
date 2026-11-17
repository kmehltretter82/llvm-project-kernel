// RUN: %clang_analyze_cc1 -fstrict-flex-arrays=3 -analyzer-checker=core,alpha.qemu.GuestMemorySafety \
// RUN:   -analyzer-output=text -verify -verify-ignore-unexpected=note %s

typedef __SIZE_TYPE__ size_t;
typedef __UINT8_TYPE__ uint8_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __UINT64_TYPE__ uint64_t;
typedef uint64_t hwaddr;
void *malloc(size_t);

typedef struct MemTxAttrs {
  unsigned int unspecified : 1;
  unsigned int secure : 1;
  unsigned int requester_id : 16;
} MemTxAttrs;

typedef struct MemoryRegionOps {
  uint64_t (*read)(void *, uint64_t, unsigned);
  void (*write)(void *, uint64_t, uint64_t, unsigned);
  int (*read_with_attrs)(void *, uint64_t, uint64_t *, unsigned, MemTxAttrs);
  int (*write_with_attrs)(void *, uint64_t, uint64_t, unsigned, MemTxAttrs);
  unsigned endianness;
  struct {
    unsigned min_access_size, max_access_size;
    _Bool unaligned;
    _Bool (*accepts)(void *, uint64_t, unsigned, _Bool, MemTxAttrs);
  } valid;
  struct {
    unsigned min_access_size, max_access_size;
    _Bool unaligned;
  } impl;
} MemoryRegionOps;

typedef struct IrqControllerState {
  int cpu_irqs[8];
  int regs[4];
} IrqControllerState;

// Part 2.2(a): MemTxAttrs.requester_id is host bus metadata, not guest MMIO data.
static int irq_read_with_attrs(void *opaque, uint64_t addr, uint64_t *data,
                               unsigned size, MemTxAttrs attrs) {
  IrqControllerState *s = opaque;
  *data = s->cpu_irqs[attrs.requester_id]; // no-warning
  return 0;
}

// Control: guest addr and data in write_with_attrs remain tainted.
static int irq_write_with_attrs(void *opaque, uint64_t addr, uint64_t data,
                                unsigned size, MemTxAttrs attrs) {
  IrqControllerState *s = opaque;
  (void)s->cpu_irqs[attrs.requester_id]; // no-warning
  s->regs[addr] = (int)data; // expected-warning {{Level B: guest-controlled array index may exceed the host object element count}}
  return 0;
}

typedef struct FlexOpaqueDevice {
  unsigned header;
  int entries[];
} FlexOpaqueDevice;

typedef struct ZeroLenOpaqueDevice {
  unsigned header;
  int entries[0];
} ZeroLenOpaqueDevice;

// Part 2.2(b): Unallocated symbolic opaque device with flexible [] or [0] member
// under -fstrict-flex-arrays=3 must not report bogus "elements 0".
static uint64_t flex_opaque_read(void *opaque, uint64_t addr, unsigned size) {
  FlexOpaqueDevice *s = opaque;
  return s->entries[addr & 7]; // no-warning
}

static uint64_t zerolen_opaque_read(void *opaque, uint64_t addr, unsigned size) {
  ZeroLenOpaqueDevice *s = opaque;
  return s->entries[addr & 7]; // no-warning
}

// Control: concrete heap allocation of flexible struct still reports real OOB!
static void flex_heap_oob_write(void *opaque, uint64_t addr, uint64_t data,
                                unsigned size) {
  FlexOpaqueDevice *p = malloc(sizeof(*p) + 2 * sizeof(int));
  if (!p)
    return;
  p->entries[2 + (data & 1)] = 42; // expected-warning {{Level A: guest-controlled array index exceeds the host object element count}}
}

static const MemoryRegionOps ops_r = {.read_with_attrs = irq_read_with_attrs};
static const MemoryRegionOps ops_w = {.write_with_attrs = irq_write_with_attrs};
static const MemoryRegionOps ops_f1 = {.read = flex_opaque_read};
static const MemoryRegionOps ops_f2 = {.read = zerolen_opaque_read};
static const MemoryRegionOps ops_f3 = {.write = flex_heap_oob_write};

typedef struct PMBusPage {
  uint32_t page_cfg;
} PMBusPage;

typedef struct PMBusLikeDev {
  uint8_t num_pages;
  PMBusPage *pages;
} PMBusLikeDev;

static void pmbus_like_alloc(PMBusLikeDev *pm, uint8_t count) {
  pm->num_pages = count;
}

static void pmbus_like_write(void *opaque, hwaddr addr, uint64_t val, unsigned sz) {
  PMBusLikeDev *pm = opaque;
  if (pm->num_pages == 0) {
    pmbus_like_alloc(pm, 1);
  }
  if (addr < pm->num_pages) {
    pm->pages[addr].page_cfg = (uint32_t)val; // no-warning (must not emit elements 0)
  }
}
static const MemoryRegionOps pmbus_like_ops = {.write = pmbus_like_write};
