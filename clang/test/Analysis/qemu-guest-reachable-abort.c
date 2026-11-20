// RUN: %clang_analyze_cc1 -Wno-empty-body -analyzer-checker=alpha.qemu.GuestReachableAbort -verify %s

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef uint64_t hwaddr;
typedef _Bool bool;
#define NULL ((void *)0)

void __assert_fail(const char *expr, const char *file, unsigned line,
                   const char *func) __attribute__((noreturn));
/* glibc >= 2.35, GNU C */
#define assert(e)                                                              \
  ((void)sizeof((e) ? 1 : 0), __extension__({                                  \
     if (e)                                                                    \
       ;                                                                       \
     else                                                                      \
       __assert_fail(#e, __FILE__, __LINE__, __func__);                        \
   }))
/* strict-ANSI glibc form */
#define assert_ternary(e)                                                      \
  ((e) ? (void)0 : __assert_fail(#e, __FILE__, __LINE__, __func__))

void g_assertion_message_expr(const char *domain, const char *file, int line,
                              const char *func, const char *expr)
    __attribute__((noreturn));
#define G_LIKELY(e)                                                            \
  __builtin_expect(({                                                          \
                     int _g_boolean_var_;                                      \
                     if (e)                                                    \
                       _g_boolean_var_ = 1;                                    \
                     else                                                      \
                       _g_boolean_var_ = 0;                                    \
                     _g_boolean_var_;                                          \
                   }),                                                         \
                   1)
#define g_assert(e)                                                            \
  do {                                                                         \
    if (G_LIKELY(e)) {                                                         \
    } else                                                                     \
      g_assertion_message_expr("q", __FILE__, __LINE__, __func__, #e);         \
  } while (0)
#define g_assert_not_reached()                                                 \
  do {                                                                         \
    g_assertion_message_expr("q", __FILE__, __LINE__, __func__, NULL);         \
  } while (0)

void hw_error(const char *fmt, ...) __attribute__((noreturn));
void qemu_set_irq(void *irq, int level);
uint32_t extract32(uint32_t value, int start, int length);

typedef struct MemoryRegion { int x; } MemoryRegion;
typedef struct MemoryRegionOps {
  uint64_t (*read)(void *opaque, hwaddr addr, unsigned size);
  void (*write)(void *opaque, hwaddr addr, uint64_t data, unsigned size);
  int endianness;
  struct {
    unsigned min_access_size;
    unsigned max_access_size;
  } valid;
  struct {
    unsigned min_access_size;
    unsigned max_access_size;
  } impl;
} MemoryRegionOps;
void memory_region_init_io(MemoryRegion *mr, void *owner,
                           const MemoryRegionOps *ops, void *opaque,
                           const char *name, uint64_t size);

typedef struct PCIDevice PCIDevice;
int pci_dma_read(PCIDevice *dev, uint64_t addr, void *buf, uint64_t len);

typedef struct NetClientState NetClientState;
typedef struct NetClientInfo {
  int type;
  size_t size;
  ssize_t (*receive)(NetClientState *nc, const uint8_t *buf, size_t size);
} NetClientInfo;

typedef struct Fifo8 {
  uint8_t *data;
  uint32_t capacity;
  uint32_t head;
  uint32_t num;
} Fifo8;
uint8_t fifo8_pop(Fifo8 *fifo);
bool fifo8_is_empty(Fifo8 *fifo);

typedef struct Dev {
  MemoryRegion mmio;
  int irq_base;
  unsigned irq_num;
  void *irqs[224];
  unsigned sel;
  unsigned sel_masked;
  unsigned fixed_count;
  unsigned divisor;
  void *ptr;
  Fifo8 rx;
  Fifo8 rx_checked;
  PCIDevice *pci;
} Dev;

/* === Finding 121 shape: loongarch_pch_msi === */
static void msi_write(void *opaque, hwaddr addr, uint64_t val, unsigned size) {
  Dev *s = opaque;
  int irq_num;

  irq_num = (val & 0xff) - s->irq_base;
  // expected-warning@+1 {{assertion in 'msi_write' can fail on guest MMIO write value of 'msi_write'}}
  assert(irq_num < s->irq_num);
  qemu_set_irq(s->irqs[irq_num], 1);
}

static uint64_t msi_read(void *opaque, hwaddr addr, unsigned size) {
  return 0;
}

static const MemoryRegionOps msi_ops = {
    .read = msi_read,
    .write = msi_write,
};

/* === Bounded by a mask, by a guard, or by an inverse guard: no report === */
static void bounded_write(void *opaque, hwaddr addr, uint64_t val,
                          unsigned size) {
  Dev *s = opaque;
  unsigned idx = val & 7;
  assert(idx < 8);
  g_assert(extract32(val, 0, 4) < 16);

  if (val >= 16)
    return;
  assert(val < 16);

  unsigned irq = val + 3;
  if (irq >= s->irq_num)
    return;
  assert(irq < s->irq_num);

  assert(s->fixed_count < 4); /* not guest-controlled */
  assert(s->ptr);             /* pointer check */
}

/* === Interprocedural: guest value reaches a helper's assert === */
static void set_line(Dev *s, unsigned n) {
  // expected-warning@+1 {{assertion in 'set_line' can fail on guest MMIO write value of 'callee_write'}}
  assert_ternary(n < 4);
}

/* Static helper only ever called with masked values: no report. */
static void set_line_masked(Dev *s, unsigned n) {
  assert(n < 4);
}

static void callee_write(void *opaque, hwaddr addr, uint64_t val,
                         unsigned size) {
  Dev *s = opaque;
  set_line(s, val);
  set_line_masked(s, val & 3);
}

/* === Guest-stored device state === */
static void stored_write(void *opaque, hwaddr addr, uint64_t val,
                         unsigned size) {
  Dev *s = opaque;
  s->sel = val;
  s->sel_masked = val & 31;
}

static void update(Dev *s) {
  /* V6: cross-handler device-field taint is suppressed for virt-scope precision. */
  assert(s->sel < 32);
  assert(s->sel_masked < 32);
}

/* === Switch coverage over the address and the access size === */
static uint64_t small_read(void *opaque, hwaddr addr, unsigned size) {
  switch (addr) {
  case 0:
    return 1;
  case 4:
    return 2;
  default:
    g_assert_not_reached(); /* region is 8 bytes, 4-byte accesses: covered */
  }
  switch (size) {
  case 1:
  case 2:
  case 4:
    return 0;
  default:
    g_assert_not_reached(); /* default access sizes are 1..4: covered */
  }
}

static uint64_t big_read(void *opaque, hwaddr addr, unsigned size) {
  switch (addr) {
  case 0:
    return 1;
  case 4:
    return 2;
  case 8:
    // expected-warning@+1 {{hw_error() in 'big_read' is reached in a case of a switch on guest MMIO address}}
    hw_error("unimplemented register");
  default:
    // expected-warning@+1 {{g_assert_not_reached() in 'big_read' is reached in the default case of a switch on guest MMIO address}}
    g_assert_not_reached();
  }
}

static const MemoryRegionOps small_ops = {
    .read = small_read,
    .write = bounded_write,
    .valid = {.min_access_size = 4, .max_access_size = 4},
};

static const MemoryRegionOps big_ops = {
    .read = big_read,
    .write = callee_write,
};

static const MemoryRegionOps stored_ops = {
    .read = msi_read,
    .write = stored_write,
};

/* === Read-only register block === */
static void ro_write(void *opaque, hwaddr addr, uint64_t val, unsigned size) {
  // expected-warning@+1 {{hw_error() is reached unconditionally in 'ro_write'}}
  hw_error("read-only device");
}

static const MemoryRegionOps ro_ops = {
    .read = msi_read,
    .write = ro_write,
};

/* === FIFO helpers (rule B) === */
static uint64_t fifo_read(void *opaque, hwaddr addr, unsigned size) {
  Dev *s = opaque;
  if (addr == 0) {
    // expected-warning@+1 {{fifo8_pop() on 'rx' in guest-reachable 'fifo_read' has no fill-level check}}
    return fifo8_pop(&s->rx);
  }
  if (fifo8_is_empty(&s->rx_checked))
    return 0;
  return fifo8_pop(&s->rx_checked);
}

static const MemoryRegionOps fifo_ops = {
    .read = fifo_read,
    .write = msi_write,
};

/* === Guest DMA data === */
struct desc {
  uint32_t len;
  uint32_t flags;
};

static void process_ring(Dev *s, uint64_t ring) {
  struct desc d;
  pci_dma_read(s->pci, ring, &d, sizeof(d));
  // expected-warning@+1 {{can fail on guest memory read by pci_dma_read()}}
  g_assert(d.len <= 64);
}

/* === Remote network input === */
static ssize_t nic_receive(NetClientState *nc, const uint8_t *buf,
                           size_t size) {
  // expected-warning@+1 {{can fail on received packet length}}
  assert(size >= 14);
  return size;
}

static NetClientInfo nic_info = {
    .type = 1,
    .size = 8,
    .receive = nic_receive,
};

/* === Rule C: division by a guest value === */
static void div_write(void *opaque, hwaddr addr, uint64_t val, unsigned size) {
  Dev *s = opaque;
  unsigned d = val;
  unsigned q = 1000 / (val | 1); /* never zero */
  if (!d)
    return;
  q = 1000 / d; /* zero excluded by the guard */
  s->divisor = val;
  (void)q;
}

static const MemoryRegionOps div_ops = {
    .read = msi_read,
    .write = div_write,
};

static unsigned tick(Dev *s) {
  /* V6: cross-handler device-field taint is suppressed for virt-scope precision. */
  return 1000000 / s->divisor;
}

/* === VNC client messages === */
typedef struct VncState VncState;
typedef int VncReadEvent(VncState *vs, uint8_t *data, size_t len);
void vnc_read_when(VncState *vs, VncReadEvent *func, size_t expecting);

static int client_msg(VncState *vs, uint8_t *data, size_t len) {
  // expected-warning@+1 {{can fail on VNC client message data}}
  assert(data[1] < 4);
  return 0;
}

void vnc_start(VncState *vs) { vnc_read_when(vs, client_msg, 1); }

void dev_realize(Dev *s) {
  memory_region_init_io(&s->mmio, NULL, &msi_ops, s, "msi", 0x100);
  memory_region_init_io(&s->mmio, NULL, &small_ops, s, "small", 8);
  memory_region_init_io(&s->mmio, NULL, &big_ops, s, "big", 0x100);
  memory_region_init_io(&s->mmio, NULL, &stored_ops, s, "stored", 0x100);
  memory_region_init_io(&s->mmio, NULL, &ro_ops, s, "ro", 0x100);
  memory_region_init_io(&s->mmio, NULL, &fifo_ops, s, "fifo", 0x100);
  memory_region_init_io(&s->mmio, NULL, &div_ops, s, "div", 0x100);
  update(s);
  process_ring(s, 0);
  tick(s);
}
