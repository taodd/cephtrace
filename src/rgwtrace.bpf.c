#define BPF_KERNEL_SPACE

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
#include <string.h>

#include "bpf_ceph_types.h"
#include "bpf_utils.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_op_k);
  __type(value, struct rgw_op_v);
  __uint(max_entries, 8192);
} ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_bg_k);
  __type(value, struct rgw_bg_v);
  __uint(max_entries, 1024);
} bg_ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} rb_drops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, int);
  __type(value, struct VarField);
  __uint(max_entries, 256);
} hprobes SEC(".maps");

const volatile __u64 LATENCY_THRESHOLD_NS = 0;

// Keep struct rgw_op_v and rgw_bg_v off the 512-byte BPF stack.
static struct rgw_op_v zero_rgw_op_v = {};
static struct rgw_bg_v zero_rgw_bg_v = {};

static __always_inline void count_rb_drop(void) {
  __u32 zero = 0;
  __u64 *cnt = bpf_map_lookup_elem(&rb_drops, &zero);
  if (cnt != NULL)
    (*cnt)++;
}

static __always_inline int read_hprobe_varfield(struct pt_regs *ctx,
                                                int varid,
                                                void *dst,
                                                size_t size) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (vf == NULL)
    return -1;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  __u64 addr = fetch_var_member_addr(v, vf);
  if (addr == 0)
    return -1;
  return bpf_probe_read_user(dst, size, (void *)addr);
}

static __always_inline int read_hprobe_scalar_u64(struct pt_regs *ctx,
                                                  int varid,
                                                  __u64 *dst) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (vf == NULL)
    return -1;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  if (vf->varloc.stack)
    return bpf_probe_read_user(dst, sizeof(*dst),
                               (void *)(v + vf->varloc.offset));
  *dst = v + vf->varloc.offset;
  return 0;
}

static __always_inline int read_hprobe_scalar_u32(struct pt_regs *ctx,
                                                  int varid,
                                                  __u32 *dst) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (vf == NULL)
    return -1;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  if (vf->varloc.stack)
    return bpf_probe_read_user(dst, sizeof(*dst),
                               (void *)(v + vf->varloc.offset));
  *dst = (__u32)(v + vf->varloc.offset);
  return 0;
}

static __always_inline void submit_bg_event(struct rgw_bg_k *key,
                                            struct rgw_bg_v *vp) {
  if (LATENCY_THRESHOLD_NS > 0 &&
      (vp->finish_stamp <= vp->start_stamp ||
       (vp->finish_stamp - vp->start_stamp) < LATENCY_THRESHOLD_NS)) {
    bpf_map_delete_elem(&bg_ops, key);
    return;
  }

  struct rgw_bg_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct rgw_bg_v), 0);
  if (e == NULL) {
    count_rb_drop();
    bpf_map_delete_elem(&bg_ops, key);
    return;
  }
  *e = *vp;
  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  bpf_map_delete_elem(&bg_ops, key);
}

static __always_inline void capture_rtti_op_name(struct rgw_op_v *vp,
                                                 __u64 op_ptr) {
  if (op_ptr == 0 || vp->op_name[0] != '\0')
    return;
  __u64 vptr = 0;
  if (bpf_probe_read_user(&vptr, sizeof(vptr), (void *)op_ptr) != 0 ||
      vptr == 0)
    return;
  __u64 tinfo = 0;
  if (bpf_probe_read_user(&tinfo, sizeof(tinfo), (void *)(vptr - 8)) != 0 ||
      tinfo == 0)
    return;
  __u64 tname = 0;
  if (bpf_probe_read_user(&tname, sizeof(tname), (void *)(tinfo + 8)) != 0 ||
      tname == 0)
    return;
  bpf_probe_read_user_str(vp->op_name, sizeof(vp->op_name), (void *)tname);
}

static __always_inline void read_hprobe_std_string(struct pt_regs *ctx,
                                                   int len_varid,
                                                   int ptr_varid,
                                                   char *dst,
                                                   __u32 max_pow2) {
  __u64 len = 0;
  __u64 ptr = 0;
  if (read_hprobe_varfield(ctx, len_varid, &len, sizeof(len)) != 0)
    return;
  if (read_hprobe_varfield(ctx, ptr_varid, &ptr, sizeof(ptr)) != 0)
    return;
  if (ptr == 0 || len == 0)
    return;
  if (len > max_pow2 - 1)
    len = max_pow2 - 1;
  __u32 rlen = (__u32)len;
  bpf_probe_read_user(dst, rlen & (max_pow2 - 1), (void *)ptr);
}

SEC("uprobe")
int uprobe_req_state_ctor(struct pt_regs *ctx) {
  __u64 id = 0;
  if (read_hprobe_scalar_u64(ctx, 0, &id) != 0)
    return 0;

  struct rgw_op_k key = {};
  key.pid = get_pid();
  key.req_id = id;

  bpf_map_update_elem(&ops, &key, &zero_rgw_op_v, 0);
  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->req_id = key.req_id;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_auth_apply(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 10, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp != NULL && vp->auth_stamp == 0)
    vp->auth_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_process_authenticated(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 20, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;
  if (vp->perm_stamp == 0)
    vp->perm_stamp = bpf_ktime_get_boot_ns();

  __u64 op_ptr = 0;
  if (read_hprobe_varfield(ctx, 21, &op_ptr, sizeof(op_ptr)) == 0)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_rate_limit(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 30, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp != NULL && vp->exec_stamp == 0)
    vp->exec_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_writer_drain(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 40, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp != NULL && vp->commit_stamp == 0)
    vp->commit_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_end_header(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 50, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;
  if (vp->header_stamp == 0)
    vp->header_stamp = bpf_ktime_get_boot_ns();

  __u64 op_ptr = 0;
  if (read_hprobe_scalar_u64(ctx, 51, &op_ptr) == 0)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_log_op(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 60, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;
  if (vp->log_stamp == 0)
    vp->log_stamp = bpf_ktime_get_boot_ns();

  __u64 op_ptr = 0;
  if (read_hprobe_scalar_u64(ctx, 61, &op_ptr) == 0)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_req_state_dtor(struct pt_regs *ctx) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, 70, &key.req_id, sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  if (LATENCY_THRESHOLD_NS > 0 &&
      (vp->finish_stamp <= vp->start_stamp ||
       (vp->finish_stamp - vp->start_stamp) < LATENCY_THRESHOLD_NS)) {
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }

  read_hprobe_varfield(ctx, 71, &vp->http_ret, sizeof(vp->http_ret));
  read_hprobe_varfield(ctx, 72, &vp->ret, sizeof(vp->ret));
  read_hprobe_varfield(ctx, 73, &vp->obj_size, sizeof(vp->obj_size));
  read_hprobe_varfield(ctx, 74, &vp->content_length, sizeof(vp->content_length));

  __u64 method_ptr = 0;
  if (read_hprobe_varfield(ctx, 75, &method_ptr, sizeof(method_ptr)) == 0 &&
      method_ptr != 0) {
    bpf_probe_read_user_str(vp->method, sizeof(vp->method), (void *)method_ptr);
  }

  read_hprobe_std_string(ctx, 76, 77, vp->bucket_name, RGW_BUCKET_NAME_LEN);
  read_hprobe_std_string(ctx, 78, 79, vp->uri, RGW_URI_LEN);
  if (vp->uri[0] == '\0') {
    read_hprobe_std_string(ctx, 80, 81, vp->uri, RGW_URI_LEN);
  }

  struct rgw_op_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct rgw_op_v), 0);
  if (e == NULL) {
    count_rb_drop();
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }
  *e = *vp;
  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  bpf_map_delete_elem(&ops, &key);
  return 0;
}

SEC("uprobe")
int uprobe_gc_process_enter(struct pt_regs *ctx) {
  __u32 idx = 0;
  if (read_hprobe_scalar_u32(ctx, 100, &idx) != 0)
    return 0;

  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_GC;
  vp->shard_id = (__s32)idx;
  vp->count = 0;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_cls_refcount_put(struct pt_regs *ctx) {
  (void)ctx;
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp != NULL && vp->bg_type == RGW_BG_GC)
    vp->count++;
  return 0;
}

SEC("uretprobe")
int uretprobe_gc_process_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_GC)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  if (vp->count > 0 || vp->ret < 0) {
    submit_bg_event(&key, vp);
  } else {
    bpf_map_delete_elem(&bg_ops, &key);
  }
  return 0;
}

SEC("uprobe")
int uprobe_lc_set_entry(struct pt_regs *ctx) {
  __u32 status = 0;
  if (read_hprobe_varfield(ctx, 112, &status, sizeof(status)) != 0)
    return 0;

  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  if (status == 1) {
    bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
    struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
    if (vp == NULL)
      return 0;
    vp->pid = key.pid;
    vp->tid = key.tid;
    vp->bg_type = RGW_BG_LC;
    vp->start_stamp = bpf_ktime_get_boot_ns();
    vp->count = 1;
    vp->shard_id = -1;
    read_hprobe_std_string(ctx, 110, 111, vp->target, RGW_BG_TARGET_LEN);
  } else if (status == 2 || status == 3) {
    struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
    if (vp == NULL || vp->bg_type != RGW_BG_LC)
      return 0;
    vp->finish_stamp = bpf_ktime_get_boot_ns();
    vp->ret = (status == 3) ? 0 : -1;
    submit_bg_event(&key, vp);
  }
  return 0;
}

SEC("uprobe")
int uprobe_lc_rm_entry(struct pt_regs *ctx) {
  (void)ctx;
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_LC)
    return 0;
  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = -2;
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_reshard_enter(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_RESHARD;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  read_hprobe_std_string(ctx, 120, 121, vp->target, RGW_BG_TARGET_LEN);

  __u32 old_s = 0;
  __u32 new_s = 0;
  read_hprobe_varfield(ctx, 122, &old_s, sizeof(old_s));
  read_hprobe_varfield(ctx, 123, &new_s, sizeof(new_s));
  vp->shard_id = old_s;
  vp->count = new_s;
  return 0;
}

SEC("uretprobe")
int uretprobe_reshard_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_RESHARD)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_objexp_enter(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_OBJEXP;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->count = 1;
  vp->shard_id = -1;
  read_hprobe_std_string(ctx, 130, 131, vp->target, RGW_BG_TARGET_LEN);
  read_hprobe_std_string(ctx, 132, 133, vp->subtarget, RGW_BUCKET_NAME_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_objexp_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_OBJEXP)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_quota_sync_enter(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_QUOTA;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->count = 1;
  vp->shard_id = -1;
  read_hprobe_std_string(ctx, 140, 141, vp->target, RGW_BG_TARGET_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_quota_sync_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_QUOTA)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_usage_flush_enter(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_USAGE;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->count = 1;
  vp->shard_id = -1;
  read_hprobe_std_string(ctx, 150, 151, vp->target, RGW_BG_TARGET_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_usage_flush_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_USAGE)
    return 0;

  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_notif_batch_enter(struct pt_regs *ctx) {
  char comm[16] = {};
  bpf_get_current_comm(&comm, sizeof(comm));
  if (comm[0] != 'n' || comm[1] != 'o' || comm[2] != 't' ||
      comm[3] != 'i' || comm[4] != 'f') {
    return 0;
  }

  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return 0;

  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = RGW_BG_NOTIFY;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->count = 0;
  vp->shard_id = -1;
  read_hprobe_std_string(ctx, 160, 161, vp->target, RGW_BG_TARGET_LEN);
  read_hprobe_std_string(ctx, 162, 163, vp->subtarget, RGW_BUCKET_NAME_LEN);
  return 0;
}

SEC("uprobe")
int uprobe_notif_batch_done(struct pt_regs *ctx) {
  struct rgw_bg_k key = {};
  key.pid = get_pid();
  key.tid = get_tid();

  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_NOTIFY)
    return 0;

  __u64 cnt = 0;
  read_hprobe_scalar_u64(ctx, 165, &cnt);
  vp->count = cnt;
  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = 0;
  submit_bg_event(&key, vp);
  return 0;
}
