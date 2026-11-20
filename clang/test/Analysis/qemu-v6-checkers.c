// RUN: %clang_analyze_cc1 -triple x86_64-unknown-linux-gnu \
// RUN:   -analyzer-checker=core,alpha.qemu.GuestReachableAbort,alpha.qemu.AsyncTeardown,alpha.qemu.ReentrancyGuard,alpha.qemu.GuestMemorySafety \
// RUN:   -verify %s

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef long int64_t;
typedef unsigned long size_t;
typedef long ssize_t;
typedef uint64_t hwaddr;

void __assert_fail(const char *, const char *, unsigned, const char *)
    __attribute__((noreturn));
#define assert(e) ((e) ? (void)0 : __assert_fail(#e, __FILE__, __LINE__, __func__))

typedef struct MemReentrancyGuard {
  _Bool engaged_in_io;
} MemReentrancyGuard;

typedef struct BusState BusState;
typedef struct DeviceState {
  MemReentrancyGuard mem_reentrancy_guard;
  BusState *parent_bus;
} DeviceState;

struct BusState {
  DeviceState *parent;
};

typedef struct QEMUBH QEMUBH;
typedef struct QEMUTimer QEMUTimer;
typedef struct BdrvChild BdrvChild;
typedef struct BlockBackend BlockBackend;

QEMUBH *qemu_bh_new(void (*cb)(void *), void *opaque);
QEMUBH *qemu_bh_new_guarded(void (*cb)(void *), void *opaque,
                            MemReentrancyGuard *guard);
void qemu_bh_delete(QEMUBH *bh);
QEMUTimer *timer_new_ns(int type, void (*cb)(void *), void *opaque);
void timer_free(QEMUTimer *ts);
int dma_memory_read(void *as, uint64_t addr, void *buf, uint64_t len, int attrs);
int bdrv_pread(BdrvChild *child, int64_t offset, int64_t bytes, void *buf, int flags);
int nbd_read32(void *ioc, uint32_t *val, const char *desc, void **errp);
void *g_malloc(size_t n_bytes);

typedef struct MemoryRegionOps {
  uint64_t (*read)(void *opaque, hwaddr addr, unsigned size);
  void (*write)(void *opaque, hwaddr addr, uint64_t data, unsigned size);
  struct {
    unsigned min_access_size;
    unsigned max_access_size;
  } impl;
  struct {
    unsigned min_access_size;
    unsigned max_access_size;
  } valid;
} MemoryRegionOps;

typedef struct MemoryRegion MemoryRegion;
void memory_region_init_io(MemoryRegion *mr, void *owner,
                           const MemoryRegionOps *ops, void *opaque,
                           const char *name, uint64_t size);

// 1. GuestReachableAbort: guest MMIO write division by zero + assertion
static void test_mmio_write(void *opaque, hwaddr addr, uint64_t val,
                            unsigned size) {
  uint32_t period = (uint32_t)val;
  uint32_t rem = 1024u % period; // expected-warning{{modulo in 'test_mmio_write' by guest MMIO write value of 'test_mmio_write' (MemoryRegionOps 'test_ops' write handler) can divide by zero [rank 5 guest-kernel sink=sigfpe score=4]}}
  (void)rem;
  assert(val < 16); // expected-warning{{assertion in 'test_mmio_write' can fail on guest MMIO write value of 'test_mmio_write' (MemoryRegionOps 'test_ops' write handler) [rank 5 guest-kernel sink=abort score=4]}}
}

static const MemoryRegionOps test_ops = {
    .write = test_mmio_write,
    .impl = {4, 4},
    .valid = {4, 4},
};

void test_register_mmio(MemoryRegion *mr, void *dev) {
  memory_region_init_io(mr, dev, &test_ops, dev, "test", 0x100);
}

// 2. AsyncTeardown: BH created in realize, missing qemu_bh_delete in unrealize
typedef struct TestAsyncDev {
  DeviceState parent_obj;
  QEMUBH *worker_bh;
  void *as;
} TestAsyncDev;

typedef struct DeviceClass {
  void (*realize)(DeviceState *dev, void **errp);
  void (*unrealize)(DeviceState *dev);
} DeviceClass;

static void worker_bh_cb(void *opaque) {
  TestAsyncDev *s = (TestAsyncDev *)opaque;
  uint32_t tmp = 0;
  dma_memory_read(s->as, 0x1000, &tmp, sizeof(tmp), 0);
}

// 3. ReentrancyGuard: unguarded BH reaching DMA + dead non-DeviceState guard
typedef struct NonQdevSub {
  MemReentrancyGuard mem_reentrancy_guard;
  QEMUBH *sub_bh;
} NonQdevSub;

static void test_dev_realize(DeviceState *dev, void **errp) {
  TestAsyncDev *s = (TestAsyncDev *)dev;
  s->worker_bh = qemu_bh_new(worker_bh_cb, s); // expected-warning{{[qemu.reentrancy.unguarded-hw-bh] 'qemu_bh_new()' registers bottom half 'worker_bh_cb' without a MemReentrancyGuard}}
}

static void test_sub_init(NonQdevSub *sub) {
  sub->sub_bh = qemu_bh_new_guarded(worker_bh_cb, sub, &sub->mem_reentrancy_guard); // expected-warning{{[qemu.reentrancy.dead-guard] 'qemu_bh_new_guarded()' passes '&NonQdevSub::mem_reentrancy_guard'}}
}

static void test_dev_unrealize(DeviceState *dev) { // expected-warning{{[qemu.async-teardown.missing-bh-delete] teardown 'test_dev_unrealize' does not call 'qemu_bh_delete()' on 'TestAsyncDev::worker_bh'}}
  TestAsyncDev *s = (TestAsyncDev *)dev;
  (void)s;
}

void test_class_init(DeviceClass *dc) {
  dc->realize = test_dev_realize;
  dc->unrealize = test_dev_unrealize;
}

// 4. Part 2.2 GuestMemorySafety image-file BufferSource (ReturnNonNegative)
typedef struct DiskHeader {
  uint32_t magic;
  uint32_t table_idx;
} DiskHeader;

uint32_t global_table[16];

uint32_t test_image_header_oob(BdrvChild *file) {
  DiskHeader hdr;
  int ret = bdrv_pread(file, 0, sizeof(hdr), &hdr, 0);
  if (ret < 0)
    return 0;
  uint32_t idx = hdr.table_idx;
  if (idx >= 16 && idx < 32)
    return global_table[idx]; // expected-warning{{Level A: guest-controlled array index exceeds the host object element count}}
  return 0;
}
