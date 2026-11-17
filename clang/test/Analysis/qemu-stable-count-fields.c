// RUN: %clang_analyze_cc1 -analyzer-checker=core,alpha.qemu.GuestMemorySafety \
// RUN:   -analyzer-output=text -verify=plain,common -verify-ignore-unexpected=note %s
// RUN: %clang_analyze_cc1 -analyzer-checker=core,alpha.qemu.GuestMemorySafety,alpha.qemu.StableCountFields \
// RUN:   -analyzer-output=text -verify=stable,common -verify-ignore-unexpected=note %s

typedef __SIZE_TYPE__ size_t;
typedef __UINT64_TYPE__ uint64_t;
void *malloc(size_t);

typedef struct Property {
  const char *name;
  size_t offset;
} Property;

typedef struct MemoryRegionOps {
  uint64_t (*read)(void *, uint64_t, unsigned);
  void (*write)(void *, uint64_t, uint64_t, unsigned);
  unsigned endianness;
  struct {
    unsigned min_access_size, max_access_size;
    _Bool unaligned;
    _Bool (*accepts)(void *, uint64_t, unsigned, _Bool, unsigned);
  } valid;
  struct {
    unsigned min_access_size, max_access_size;
    _Bool unaligned;
  } impl;
} MemoryRegionOps;
typedef struct MemoryRegion { int o; } MemoryRegion;
void memory_region_init_io(MemoryRegion *, void *, const MemoryRegionOps *,
                           void *, const char *, uint64_t);

typedef struct S {
  int *irqs;
  int *vqs;
  int *ports;
  int *slots;
  unsigned num_harts;
  unsigned queues;     // non-num_* name, declared via DEFINE_PROP
  unsigned max_ports;  // non-num_* name, written only in dev_realize
  unsigned num_active; // num_* name, but mutated at runtime -> NOT stable!
  unsigned other;
} S;

static const Property s_props[] = {
    {.name = "queues", .offset = __builtin_offsetof(S, queues)},
    {.name = 0, .offset = 0},
};

void external_touch(S *);

static void dev_realize(S *s, unsigned p) {
  s->max_ports = p;
  s->irqs = malloc(s->num_harts * sizeof(*s->irqs));
  s->vqs = malloc(s->queues * sizeof(*s->vqs));
  s->ports = malloc(s->max_ports * sizeof(*s->ports));
  s->slots = malloc(s->num_active * sizeof(*s->slots));
}

static void runtime_helper_mutates(S *s) {
  s->num_active++;
}

// A guard on the count field, no call: never reported.
static uint64_t read_plain(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->num_harts <= addr)
    return 0;
  return s->irqs[addr];
}

// Guard on alloc-sized field, then opaque call, then use.
static uint64_t read_after_call(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->num_harts <= addr)
    return 0;
  external_touch(s);
  return s->irqs[addr]; // plain-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}

// Guard on DEFINE_PROP field ('queues', does NOT start with num_/nr_), then opaque call.
static uint64_t read_prop_queues(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->queues <= addr)
    return 0;
  external_touch(s);
  return s->vqs[addr]; // plain-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}

// Guard on realize-only field ('max_ports'), then opaque call.
static uint64_t read_realize_ports(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->max_ports <= addr)
    return 0;
  external_touch(s);
  return s->ports[addr]; // plain-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}

// Runtime-mutated field named 'num_active' MUST NOT be treated as immutable across calls!
static uint64_t read_runtime_mutated(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->num_active <= addr)
    return 0;
  external_touch(s);
  return s->slots[addr]; // common-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}

// Controls: real bugs are reported with and without the helper checker.
static uint64_t read_unguarded(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  external_touch(s);
  return s->irqs[addr]; // common-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}
static uint64_t read_wrong_guard(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->other <= addr)
    return 0;
  external_touch(s);
  return s->irqs[addr]; // common-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}
static uint64_t read_off_by_one(void *opaque, uint64_t addr, unsigned size) {
  S *s = opaque;
  if (s->num_harts < addr)
    return 0;
  external_touch(s);
  return s->irqs[addr]; // common-warning {{Level B: guest-controlled array index may exceed the host object element count}}
}

static const MemoryRegionOps o0 = {.read = read_plain};
static const MemoryRegionOps o1 = {.read = read_after_call};
static const MemoryRegionOps o2 = {.read = read_unguarded};
static const MemoryRegionOps o3 = {.read = read_wrong_guard};
static const MemoryRegionOps o4 = {.read = read_off_by_one};
static const MemoryRegionOps o5 = {.read = read_prop_queues};
static const MemoryRegionOps o6 = {.read = read_realize_ports};
static const MemoryRegionOps o7 = {.read = read_runtime_mutated};

void init_all(MemoryRegion *m, S *s) {
  (void)s_props;
  runtime_helper_mutates(s);
  memory_region_init_io(m, 0, &o0, s, "a", 4);
  memory_region_init_io(m, 0, &o1, s, "b", 4);
  memory_region_init_io(m, 0, &o2, s, "c", 4);
  memory_region_init_io(m, 0, &o3, s, "d", 4);
  memory_region_init_io(m, 0, &o4, s, "e", 4);
  memory_region_init_io(m, 0, &o5, s, "f", 4);
  memory_region_init_io(m, 0, &o6, s, "g", 4);
  memory_region_init_io(m, 0, &o7, s, "h", 4);
  dev_realize(s, 8);
}
