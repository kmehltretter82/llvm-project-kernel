// RUN: %clang_analyze_cc1 -analyzer-checker=alpha.qemu.MigratedIndex -verify %s

typedef unsigned long size_t;
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef int bool;
#define NULL ((void *)0)
#define offsetof(t, m) __builtin_offsetof(t, m)

enum VMStateFlags {
  VMS_SINGLE = 0x001,
  VMS_END = 0x20000,
};

typedef struct VMStateDescription VMStateDescription;
typedef struct VMStateField {
  const char *name;
  size_t offset;
  size_t size;
  int version_id;
  unsigned flags;
  bool (*field_exists)(void *opaque, int version_id);
} VMStateField;

struct VMStateDescription {
  const char *name;
  int unmigratable;
  int version_id;
  int (*post_load)(void *opaque, int version_id);
  const VMStateField *fields;
};

void *memcpy(void *dst, const void *src, size_t n);

// 1. Positive case: unvalidated uint32_t tx_count indexing fifo[16]
typedef struct BadUart {
  uint8_t fifo[16];
  uint32_t tx_count;
  uint8_t natural_idx;
  uint8_t table256[256];
  uint32_t masked_idx;
  uint32_t checked_idx;
} BadUart;

static void bad_uart_write(void *opaque, uint32_t val) {
  BadUart *s = opaque;
  // expected-warning@+1 {{migrated integer field 'tx_count' (type 'uint32_t', VMStateDescription 'bad-uart', struct 'BadUart') writes fixed array 'fifo[16]' in 'bad_uart_write' without a post_load bound or use-site mask}}
  s->fifo[s->tx_count] = (uint8_t)val;

  // Negative control 1: uint8_t naturally bounded within [256]
  s->table256[s->natural_idx] = 1;

  // Negative control 2: explicit bitmask below array bound
  s->fifo[s->masked_idx & 0xf] = 2;

  // Negative control 3: function-level bounds guard prior to use
  if (s->checked_idx < 16) {
    s->fifo[s->checked_idx] = 3;
  }
}

static const VMStateDescription vmstate_bad_uart = {
  .name = "bad-uart",
  .version_id = 1,
  .fields = (const VMStateField[]) {
    { .name = "tx_count", .offset = offsetof(BadUart, tx_count), .size = sizeof(uint32_t), .version_id = 1, .flags = VMS_SINGLE },
    { .name = "natural_idx", .offset = offsetof(BadUart, natural_idx), .size = sizeof(uint8_t), .version_id = 1, .flags = VMS_SINGLE },
    { .name = "masked_idx", .offset = offsetof(BadUart, masked_idx), .size = sizeof(uint32_t), .version_id = 1, .flags = VMS_SINGLE },
    { .name = "checked_idx", .offset = offsetof(BadUart, checked_idx), .size = sizeof(uint32_t), .version_id = 1, .flags = VMS_SINGLE },
    { .flags = VMS_END }
  }
};

// 2. Negative control: post_load validates count
typedef struct SafeUart {
  uint8_t fifo[16];
  uint32_t tx_count;
} SafeUart;

static int safe_uart_post_load(void *opaque, int version_id) {
  SafeUart *s = opaque;
  if (s->tx_count > 16) {
    return -1;
  }
  return 0;
}

static uint8_t safe_uart_read(void *opaque) {
  SafeUart *s = opaque;
  return s->fifo[s->tx_count]; // no-warning: validated in post_load
}

static const VMStateDescription vmstate_safe_uart = {
  .name = "safe-uart",
  .version_id = 1,
  .post_load = safe_uart_post_load,
  .fields = (const VMStateField[]) {
    { .name = "tx_count", .offset = offsetof(SafeUart, tx_count), .size = sizeof(uint32_t), .version_id = 1, .flags = VMS_SINGLE },
    { .flags = VMS_END }
  }
};
