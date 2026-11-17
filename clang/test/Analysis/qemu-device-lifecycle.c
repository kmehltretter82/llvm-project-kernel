// RUN: %clang_analyze_cc1 -analyzer-checker=alpha.qemu.DeviceLifecycle -verify %s

typedef unsigned long size_t;
typedef int bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#define offsetof(t, m) __builtin_offsetof(t, m)

typedef struct Object Object;
typedef struct ObjectClass ObjectClass;
typedef struct DeviceState DeviceState;
typedef struct PCIDevice PCIDevice;
typedef struct Error Error;
typedef struct MemoryRegion { int x; } MemoryRegion;

typedef struct DeviceClass {
  void (*realize)(DeviceState *dev, Error **errp);
  void (*unrealize)(DeviceState *dev);
  bool user_creatable;
} DeviceClass;

typedef struct Property {
  const char *name;
  size_t offset;
} Property;

typedef struct TypeInfo {
  const char *name;
  const char *parent;
  bool abstract;
  void (*instance_init)(Object *obj);
  void (*class_init)(ObjectClass *oc, const void *data);
} TypeInfo;

enum VMStateFlags {
  VMS_POINTER = 0x002,
  VMS_STRUCT = 0x008,
  VMS_END = 0x20000,
};

typedef struct VMStateDescription VMStateDescription;
typedef struct VMStateField {
  const char *name;
  size_t offset;
  unsigned flags;
  const VMStateDescription *vmsd;
  bool (*field_exists)(void *opaque, int version_id);
} VMStateField;

struct VMStateDescription {
  const char *name;
  int unmigratable;
  bool (*needed)(void *opaque);
  const VMStateField *fields;
};

void error_report(const char *fmt, ...);
void error_setg(Error **errp, const char *fmt, ...);
void error_setg_errno(Error **errp, int os_err, const char *fmt, ...);
void error_free(Error *err);
int vhost_dev_init(void *hdev, void *opaque, int btype, unsigned flags, Error **errp);
void msix_uninit(PCIDevice *dev, MemoryRegion *table_bar, MemoryRegion *pba_bar);
void msix_vector_unuse(PCIDevice *dev, unsigned vector);
void device_class_set_props(DeviceClass *dc, const Property *props);
void __assert_fail(const char *expr, const char *file, unsigned line, const char *func) __attribute__((noreturn));
#define assert(e) ((void)sizeof((e) ? 1 : 0), ((e) ? (void)0 : __assert_fail(#e, __FILE__, __LINE__, __func__)))

// === Rule D1: Silent realize return leaving required VMS_POINTER NULL (114 shape) ===
typedef struct VMBus VMBus;
typedef struct VMBusBridge {
  VMBus *bus;
} VMBusBridge;

bool hyperv_is_synic_enabled(void);
VMBus *create_vmbus(void);

static const VMStateDescription vmstate_vmbus = { .name = "vmbus" };

static const VMStateDescription vmstate_vmbus_bridge = {
  .name = "vmbus-bridge",
  .fields = (const VMStateField[]) {
    { .name = "bus", .offset = offsetof(VMBusBridge, bus), .flags = VMS_STRUCT | VMS_POINTER, .vmsd = &vmstate_vmbus },
    { .flags = VMS_END }
  }
};

static void vmbus_bridge_realize(DeviceState *dev, Error **errp) {
  VMBusBridge *b = (VMBusBridge *)dev;
  // expected-warning@+1 {{realize function 'vmbus_bridge_realize' logs an error and returns without setting 'errp', leaving the device realized with required VMS_POINTER field 'bus' equal to NULL}}
  if (!hyperv_is_synic_enabled()) {
    error_report("VMBus requires SynIC");
    return;
  }
  b->bus = create_vmbus();
}

static void vmbus_bridge_good_realize(DeviceState *dev, Error **errp) {
  VMBusBridge *b = (VMBusBridge *)dev;
  if (!hyperv_is_synic_enabled()) {
    error_setg(errp, "VMBus requires SynIC");
    return;
  }
  b->bus = create_vmbus();
}

// === Rule D2: Double error_setg* on already-populated errp (115 shape) ===
static void scmi_bad_realize(DeviceState *dev, Error **errp) {
  int ret = vhost_dev_init(dev, NULL, 0, 0, errp);
  if (ret < 0) {
    // expected-warning@+1 {{'scmi_bad_realize' passes 'errp' to 'vhost_dev_init()', which already populates '*errp' on failure, and then calls 'error_setg_errno()' on the same 'errp'}}
    error_setg_errno(errp, -ret, "vhost_dev_init failed");
    return;
  }
}

static void scmi_good_local_err_realize(DeviceState *dev, Error **errp) {
  Error *local_err = NULL;
  int ret = vhost_dev_init(dev, NULL, 0, 0, &local_err);
  if (ret < 0) {
    error_free(local_err);
    error_setg_errno(errp, -ret, "vhost_dev_init failed");
    return;
  }
}

// === Rule D3: msix_uninit before msix_vector_unuse (113 shape) ===
typedef struct Rocker {
  MemoryRegion bar;
} Rocker;

static void rocker_vectors_unuse(Rocker *r) {
  msix_vector_unuse((PCIDevice *)r, 0);
}

static void rocker_bad_uninit(Rocker *r) {
  msix_uninit((PCIDevice *)r, &r->bar, &r->bar);
  // expected-warning@+1 {{'rocker_bad_uninit' calls 'msix_uninit()' before releasing vectors via 'msix_vector_unuse()'}}
  rocker_vectors_unuse(r);
}

static void rocker_good_uninit(Rocker *r) {
  rocker_vectors_unuse(r);
  msix_uninit((PCIDevice *)r, &r->bar, &r->bar);
}

// === Rule D4: User-creatable realize asserts QOM link/property (116 shape) ===
typedef struct PnvChip PnvChip;
typedef struct PnvNMMU {
  PnvChip *chip;
} PnvNMMU;

static const Property pnv_nmmu_props[] = {
  { .name = "chip", .offset = offsetof(PnvNMMU, chip) },
};

static void pnv_nmmu_bad_realize(DeviceState *dev, Error **errp) {
  PnvNMMU *nmmu = (PnvNMMU *)dev;
  // expected-warning@+1 {{user-creatable device 'pnv-nmmu' realize 'pnv_nmmu_bad_realize' asserts unset QOM property/link field 'chip'}}
  assert(nmmu->chip);
}

static void pnv_nmmu_bad_class_init(ObjectClass *oc, const void *data) {
  DeviceClass *dc = (DeviceClass *)oc;
  dc->realize = pnv_nmmu_bad_realize;
  device_class_set_props(dc, pnv_nmmu_props);
}

static const TypeInfo pnv_nmmu_bad_info = {
  .name = "pnv-nmmu",
  .parent = "device",
  .class_init = pnv_nmmu_bad_class_init,
};

// Negative control: user_creatable = false
static void pnv_nmmu_internal_realize(DeviceState *dev, Error **errp) {
  PnvNMMU *nmmu = (PnvNMMU *)dev;
  assert(nmmu->chip);
}

static void pnv_nmmu_internal_class_init(ObjectClass *oc, const void *data) {
  DeviceClass *dc = (DeviceClass *)oc;
  dc->realize = pnv_nmmu_internal_realize;
  dc->user_creatable = false;
  device_class_set_props(dc, pnv_nmmu_props);
}

static const TypeInfo pnv_nmmu_internal_info = {
  .name = "pnv-nmmu-internal",
  .parent = "device",
  .class_init = pnv_nmmu_internal_class_init,
};

// Negative control: sys-bus-device is not user-creatable by default
static const TypeInfo pnv_nmmu_sysbus_info = {
  .name = "pnv-nmmu-sysbus",
  .parent = "sys-bus-device",
  .class_init = pnv_nmmu_bad_class_init,
};

// === Rule D5: Dropped errp in void sub-realize call (119 usb-ehci shape) ===
void usb_ehci_realize(void *s, DeviceState *dev, Error **errp);

static void usb_ehci_pci_bad_realize(PCIDevice *dev, Error **errp) {
  // expected-warning@+1 {{realize function 'usb_ehci_pci_bad_realize' passes NULL instead of 'errp' to 'usb_ehci_realize()'}}
  usb_ehci_realize(dev, (DeviceState *)dev, NULL);
}

static void usb_ehci_pci_good_realize(PCIDevice *dev, Error **errp) {
  usb_ehci_realize(dev, (DeviceState *)dev, errp);
}
