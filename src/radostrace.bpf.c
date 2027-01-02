#define BPF_KERNEL_SPACE

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
#include "bpf_ceph_types.h"
#include "bpf_utils.h"
#include "radostrace_bpf_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct client_op_k);
  __type(value, struct client_op_v);
  __uint(max_entries, 8192);
} ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps"); // all submits use BPF_RB_NO_WAKEUP; userspace drains periodically

static struct client_op_v zero_val = {};

void initialize_value(struct client_op_k key) {
  bpf_map_update_elem(&ops, &key, &zero_val, 0);
}

SEC("uprobe")
int uprobe_send_op(struct pt_regs *ctx) {
  __u64 op = fetch_register(ctx, SEND_OP_REG);
  if (op == 0)
    return 0;

  struct client_op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  RADOS_READ_OP(op, key.tid, OFF_TID);
  key.cid = radostrace_read_cid(ctx, SEND_THIS_REG);

  initialize_value(key);
  struct client_op_v *val = bpf_map_lookup_elem(&ops, &key);
  if (val == NULL) {
    return 0;
  }
  val->tid = key.tid;
  val->cid = key.cid;
  radostrace_fill_client_op(op, val);
  return 0;
}

SEC("uprobe")
int uprobe_finish_op(struct pt_regs *ctx) {
  __u64 op = fetch_register(ctx, FIN_OP_REG);
  if (op == 0)
    return 0;

  struct client_op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  RADOS_READ_OP(op, key.tid, OFF_TID);
  key.cid = radostrace_read_cid(ctx, FIN_THIS_REG);

  struct client_op_v *opv = bpf_map_lookup_elem(&ops, &key);

  if (NULL == opv) {
    bpf_printk("uprobe_finish_op, no previous send_op info, client id %lld, tid %lld\n", key.cid, key.tid);
    return 0;
  }
  opv->finish_stamp = bpf_ktime_get_boot_ns();
  // submit to ringbuf
  struct client_op_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct client_op_v), 0);
  if (NULL == e) {
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }
  *e = *opv;
  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);

  bpf_map_delete_elem(&ops, &key);

  return 0;
}
