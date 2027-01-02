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
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_op_k);
  __type(value, struct rgw_op_v);
  __uint(max_entries, 8192);
} ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_bg_k);
  __type(value, struct rgw_bg_v);
  __uint(max_entries, 8192);
} bg_ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1024 * 1024);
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
  __uint(max_entries, 512);
} hprobes SEC(".maps");

struct rgw_reshard_active_v {
  __u64 start_stamp;
  __u64 batch_start_stamp;
  __u64 entries_size_addr;
  __u64 is_truncated_addr;
  __u32 old_shards;
  __u32 new_shards;
  __u32 phase;
  __u8 in_process_entry;
  __u8 in_do_reshard;
  __u8 in_bi_list;
  __u8 pad;
  char bucket[RGW_BUCKET_NAME_LEN];
  char batch_oid[RGW_BG_TARGET_LEN];
};

struct rgw_reshard_check_v {
  __u64 num_objs;
  __u64 stamp_ns;
  char bucket[RGW_BUCKET_NAME_LEN];
};

struct rgw_reshard_blk_k {
  __u32 pid;
  __u32 pad;
  __u64 cookie;
};

struct rgw_reshard_blk_v {
  __u64 start_stamp;
  __u32 retries;
  __s32 shard_id;
  char bucket[RGW_BUCKET_NAME_LEN];
  char obj[RGW_BG_TARGET_LEN];
  char op_name[RGW_OP_NAME_LEN];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_bg_k);
  __type(value, struct rgw_reshard_active_v);
  __uint(max_entries, 1024);
} reshard_active SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_bg_k);
  __type(value, struct rgw_reshard_check_v);
  __uint(max_entries, 1024);
} reshard_check_scratch SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_reshard_blk_k);
  __type(value, struct rgw_reshard_blk_v);
  __uint(max_entries, 4096);
} reshard_blocked SEC(".maps");

#define CORO_STACK_SHIFT 19                 /* 512 KiB buckets */
#define CORO_STACK_MAX_SPAN (512 * 1024ULL) /* Beast protected_fixedsize_stack */
#define CORO_STACK_SLOTS 4

struct coro_stack_k {
  __u32 pid;
  __u32 pad;
  __u64 bucket;
};

struct coro_stack_slot {
  __u64 sp_top;
  __u64 req_id;
};

struct coro_stack_v {
  struct coro_stack_slot slots[CORO_STACK_SLOTS];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct coro_stack_k);
  __type(value, struct coro_stack_v);
  __uint(max_entries, 16384);
} coro_stacks SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct client_op_k);
  __type(value, struct rgw_rados_op_v);
  __uint(max_entries, 16384);
} rados_ops SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct rgw_bg_k);
  __type(value, __u64);
  __uint(max_entries, 4096);
} tid_active_req SEC(".maps");

const volatile __u64 LATENCY_THRESHOLD_NS = 0;
const volatile __u32 ENABLE_FG_EVENTS = 1;
const volatile __u32 ENABLE_BG_EVENTS = 0;
const volatile __u32 ENABLE_RADOS_OPS = 0;
const volatile __u32 HAS_RESHARD_PROCESS_PROBE = 0;

static __s64 reshard_blocked_cnt = 0;

// Keep large structs off the 512-byte BPF stack.
static struct rgw_op_v zero_rgw_op_v = {};
static struct rgw_bg_v zero_rgw_bg_v = {};
static struct rgw_reshard_v zero_reshard_v = {};
static struct rgw_reshard_active_v zero_reshard_active = {};
static struct rgw_reshard_check_v zero_reshard_check = {};
static struct rgw_reshard_blk_v zero_reshard_blk = {};
static struct rgw_rados_op_v zero_rgw_rados_op_v = {};

static __always_inline void coro_register_bucket(__u32 pid, __u64 bucket,
                                                 __u64 req_id, __u64 sp_top) {
  struct coro_stack_k k = {.pid = pid, .pad = 0, .bucket = bucket};
  struct coro_stack_v *v = bpf_map_lookup_elem(&coro_stacks, &k);
  if (v == NULL) {
    struct coro_stack_v nv = {};
    nv.slots[0].sp_top = sp_top;
    nv.slots[0].req_id = req_id;
    if (bpf_map_update_elem(&coro_stacks, &k, &nv, BPF_NOEXIST) == 0)
      return;
    v = bpf_map_lookup_elem(&coro_stacks, &k);
    if (v == NULL)
      return;
  }
  int empty_idx = -1;
  #pragma unroll
  for (int i = 0; i < CORO_STACK_SLOTS; ++i) {
    if (v->slots[i].req_id == req_id || v->slots[i].sp_top == sp_top) {
      v->slots[i].sp_top = sp_top;
      v->slots[i].req_id = req_id;
      return;
    }
    if (empty_idx < 0 && v->slots[i].req_id == 0)
      empty_idx = i;
  }
  int dst = (empty_idx >= 0) ? empty_idx : (int)(req_id & (CORO_STACK_SLOTS - 1));
  #pragma unroll
  for (int i = 0; i < CORO_STACK_SLOTS; ++i) {
    if (i == dst) {
      v->slots[i].sp_top = sp_top;
      v->slots[i].req_id = req_id;
      return;
    }
  }
}

static __always_inline void coro_unregister_bucket(__u32 pid, __u64 bucket,
                                                   __u64 req_id) {
  struct coro_stack_k k = {.pid = pid, .pad = 0, .bucket = bucket};
  struct coro_stack_v *v = bpf_map_lookup_elem(&coro_stacks, &k);
  if (v == NULL)
    return;
  int non_empty = 0;
  #pragma unroll
  for (int i = 0; i < CORO_STACK_SLOTS; ++i) {
    if (v->slots[i].req_id == req_id) {
      v->slots[i].req_id = 0;
      v->slots[i].sp_top = 0;
    } else if (v->slots[i].req_id != 0) {
      non_empty = 1;
    }
  }
  if (!non_empty)
    bpf_map_delete_elem(&coro_stacks, &k);
}

static __always_inline void coro_register_req(__u32 pid, __u64 req_id,
                                              __u64 sp_top) {
  __u64 b_hi = sp_top >> CORO_STACK_SHIFT;
  coro_register_bucket(pid, b_hi, req_id, sp_top);
  if (sp_top >= CORO_STACK_MAX_SPAN) {
    __u64 b_lo = (sp_top - CORO_STACK_MAX_SPAN) >> CORO_STACK_SHIFT;
    if (b_lo != b_hi)
      coro_register_bucket(pid, b_lo, req_id, sp_top);
  }
}

static __always_inline void coro_unregister_req(__u32 pid, __u64 req_id,
                                                __u64 sp_top) {
  if (sp_top == 0)
    return;
  __u64 b_hi = sp_top >> CORO_STACK_SHIFT;
  coro_unregister_bucket(pid, b_hi, req_id);
  if (sp_top >= CORO_STACK_MAX_SPAN) {
    __u64 b_lo = (sp_top - CORO_STACK_MAX_SPAN) >> CORO_STACK_SHIFT;
    if (b_lo != b_hi)
      coro_unregister_bucket(pid, b_lo, req_id);
  }
}

static __always_inline __u64 coro_lookup_req_id(__u32 pid, __u64 sp) {
  if (sp == 0)
    return 0;
  struct coro_stack_k k = {
      .pid = pid,
      .pad = 0,
      .bucket = sp >> CORO_STACK_SHIFT,
  };
  struct coro_stack_v *v = bpf_map_lookup_elem(&coro_stacks, &k);
  if (v == NULL)
    return 0;
  __u64 best_req = 0;
  __u64 best_diff = CORO_STACK_MAX_SPAN;
  #pragma unroll
  for (int i = 0; i < CORO_STACK_SLOTS; ++i) {
    __u64 rid = v->slots[i].req_id;
    __u64 top = v->slots[i].sp_top;
    if (rid != 0 && sp <= top) {
      __u64 diff = top - sp;
      if (diff < best_diff) {
        best_diff = diff;
        best_req = rid;
      }
    }
  }
  return best_req;
}

static __always_inline void count_rb_drop(void) {
  __u32 zero = 0;
  __u64 *cnt = bpf_map_lookup_elem(&rb_drops, &zero);
  if (cnt != NULL)
    (*cnt)++;
}

static __always_inline __u64 read_hprobe_varfield_addr(struct pt_regs *ctx,
                                                       int varid) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (vf == NULL)
    return 0;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  return fetch_var_member_addr(v, vf);
}

static __always_inline int read_hprobe_varfield(struct pt_regs *ctx,
                                                int varid,
                                                void *dst,
                                                size_t size) {
  __u64 addr = read_hprobe_varfield_addr(ctx, varid);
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

static __always_inline int read_hprobe_scalar_u8(struct pt_regs *ctx,
                                                 int varid,
                                                 __u8 *dst) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (vf == NULL)
    return -1;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  if (vf->varloc.stack)
    return bpf_probe_read_user(dst, sizeof(*dst),
                               (void *)(v + vf->varloc.offset));
  *dst = (__u8)(v + vf->varloc.offset);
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

static __always_inline void capture_rtti_name_buf(char *dst,
                                                  size_t dst_size,
                                                  __u64 op_ptr) {
  if (op_ptr == 0 || dst[0] != '\0')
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
  bpf_probe_read_user_str(dst, dst_size, (void *)tname);
}

static __always_inline void capture_rtti_op_name(struct rgw_op_v *vp,
                                                 __u64 op_ptr) {
  capture_rtti_name_buf(vp->op_name, sizeof(vp->op_name), op_ptr);
}

static __always_inline struct rgw_reshard_v *reserve_reshard_event(
    __u32 ev_type, __u64 now) {
  struct rgw_reshard_v *e =
      bpf_ringbuf_reserve(&rb, sizeof(struct rgw_reshard_v), 0);
  if (e == NULL) {
    count_rb_drop();
    return NULL;
  }
  *e = zero_reshard_v;
  e->pid = get_pid();
  e->tid = get_tid();
  e->ev_type = ev_type;
  e->shard_id = -1;
  e->stamp_ns = now;
  return e;
}

static __always_inline int try_unblock_reshard_cookie(__u32 pid,
                                                      __u64 cookie,
                                                      __u64 now) {
  if (cookie == 0)
    return 0;
  struct rgw_reshard_blk_k bkey = {
      .pid = pid,
      .pad = 0,
      .cookie = cookie,
  };
  struct rgw_reshard_blk_v *blk = bpf_map_lookup_elem(&reshard_blocked, &bkey);
  if (blk == NULL)
    return 0;

  struct rgw_reshard_v *e =
      reserve_reshard_event(RGW_RESHARD_EV_CLIENT_UNBLOCKED, now);
  if (e != NULL) {
    e->shard_id = blk->shard_id;
    e->retries = blk->retries;
    e->duration_ns = (now > blk->start_stamp) ? (now - blk->start_stamp) : 0;
    e->op_cookie = cookie;
    __builtin_memcpy(e->bucket, blk->bucket, sizeof(e->bucket));
    __builtin_memcpy(e->detail, blk->obj, sizeof(e->detail));
    __builtin_memcpy(e->op_name, blk->op_name, sizeof(e->op_name));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  bpf_map_delete_elem(&reshard_blocked, &bkey);
  if (reshard_blocked_cnt > 0)
    __sync_fetch_and_add(&reshard_blocked_cnt, -1);
  return 1;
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

static __always_inline struct rgw_op_v *lookup_fg_op(struct pt_regs *ctx,
                                                     int req_varid) {
  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, req_varid, &key.req_id, sizeof(key.req_id)) != 0)
    return NULL;
  key.pid = get_pid();
  return bpf_map_lookup_elem(&ops, &key);
}

static __always_inline struct rgw_bg_v *begin_bg_op(__u32 bg_type,
                                                    __u64 count,
                                                    __s64 shard_id) {
  struct rgw_bg_k key = {
      .pid = get_pid(),
      .tid = get_tid(),
  };
  bpf_map_update_elem(&bg_ops, &key, &zero_rgw_bg_v, 0);
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL)
    return NULL;
  vp->pid = key.pid;
  vp->tid = key.tid;
  vp->bg_type = bg_type;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->count = count;
  vp->shard_id = shard_id;
  return vp;
}

static __always_inline int finish_bg_retprobe(struct pt_regs *ctx,
                                              __u32 expected_type) {
  struct rgw_bg_k key = {
      .pid = get_pid(),
      .tid = get_tid(),
  };
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != expected_type)
    return 0;
  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = (__s32)PT_REGS_RC(ctx);
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_req_state_ctor(struct pt_regs *ctx) {
  __u64 id = 0;
  if (read_hprobe_scalar_u64(ctx, RGW_HP_REQ_CTOR, &id) != 0)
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
  vp->reshard_block_shard = -1;
  vp->start_stamp = bpf_ktime_get_boot_ns();
  vp->coro_sp_top = PT_REGS_SP(ctx) + 512;
  coro_register_req(key.pid, key.req_id, vp->coro_sp_top);
  return 0;
}

SEC("uprobe")
int uprobe_auth_apply(struct pt_regs *ctx) {
  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_AUTH_APPLY);
  if (vp != NULL && vp->auth_stamp == 0)
    vp->auth_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_process_authenticated(struct pt_regs *ctx) {
  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_PROC_AUTH);
  if (vp == NULL)
    return 0;
  if (vp->perm_stamp == 0)
    vp->perm_stamp = bpf_ktime_get_boot_ns();

  __u64 op_ptr = 0;
  if (read_hprobe_varfield(ctx, RGW_HP_PROC_AUTH + 1, &op_ptr, sizeof(op_ptr)) == 0)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_rate_limit(struct pt_regs *ctx) {
  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_RATE_LIMIT);
  if (vp != NULL && vp->exec_stamp == 0)
    vp->exec_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_writer_drain(struct pt_regs *ctx) {
  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_WRITER_DRAIN);
  if (vp != NULL && vp->commit_stamp == 0)
    vp->commit_stamp = bpf_ktime_get_boot_ns();
  return 0;
}

SEC("uprobe")
int uprobe_end_header(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  __u64 op_ptr = 0;
  int has_op =
      (read_hprobe_scalar_u64(ctx, RGW_HP_END_HEADER + 1, &op_ptr) == 0);

  if (reshard_blocked_cnt > 0) {
    __u32 pid = get_pid();
    int matched = 0;
    if (has_op && op_ptr != 0)
      matched = try_unblock_reshard_cookie(pid, op_ptr, now);
    if (!matched) {
      __u64 s_ptr = 0;
      if (read_hprobe_scalar_u64(ctx, RGW_HP_END_HEADER + 2, &s_ptr) == 0 &&
          s_ptr != 0) {
        try_unblock_reshard_cookie(pid, s_ptr, now);
      }
    }
  }

  if (!ENABLE_FG_EVENTS)
    return 0;

  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_END_HEADER);
  if (vp == NULL)
    return 0;
  if (vp->header_stamp == 0)
    vp->header_stamp = now;
  if (vp->reshard_block_start != 0 && vp->reshard_block_ns == 0) {
    vp->reshard_block_ns =
        (now > vp->reshard_block_start) ? (now - vp->reshard_block_start) : 0;
  }

  if (has_op)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_log_op(struct pt_regs *ctx) {
  struct rgw_op_v *vp = lookup_fg_op(ctx, RGW_HP_LOG_OP);
  if (vp == NULL)
    return 0;
  if (vp->log_stamp == 0)
    vp->log_stamp = bpf_ktime_get_boot_ns();

  __u64 op_ptr = 0;
  if (read_hprobe_scalar_u64(ctx, RGW_HP_LOG_OP + 1, &op_ptr) == 0)
    capture_rtti_op_name(vp, op_ptr);
  return 0;
}

SEC("uprobe")
int uprobe_req_state_dtor(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  if (reshard_blocked_cnt > 0) {
    __u64 s_ptr = 0;
    if (read_hprobe_scalar_u64(ctx, RGW_HP_REQ_DTOR + 12, &s_ptr) == 0 &&
        s_ptr != 0) {
      try_unblock_reshard_cookie(get_pid(), s_ptr, now);
    }
  }

  if (!ENABLE_FG_EVENTS)
    return 0;

  struct rgw_op_k key = {};
  if (read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR, &key.req_id,
                           sizeof(key.req_id)) != 0)
    return 0;
  key.pid = get_pid();

  struct rgw_op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;

  coro_unregister_req(key.pid, key.req_id, vp->coro_sp_top);

  vp->finish_stamp = now;
  if (vp->reshard_block_start != 0 && vp->reshard_block_ns == 0) {
    vp->reshard_block_ns =
        (now > vp->reshard_block_start) ? (now - vp->reshard_block_start) : 0;
  }
  if (LATENCY_THRESHOLD_NS > 0 &&
      (vp->finish_stamp <= vp->start_stamp ||
       (vp->finish_stamp - vp->start_stamp) < LATENCY_THRESHOLD_NS)) {
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }

  read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR + 1, &vp->http_ret,
                       sizeof(vp->http_ret));
  read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR + 2, &vp->ret, sizeof(vp->ret));
  read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR + 3, &vp->obj_size,
                       sizeof(vp->obj_size));
  read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR + 4, &vp->content_length,
                       sizeof(vp->content_length));

  __u64 method_ptr = 0;
  if (read_hprobe_varfield(ctx, RGW_HP_REQ_DTOR + 5, &method_ptr,
                           sizeof(method_ptr)) == 0 &&
      method_ptr != 0) {
    bpf_probe_read_user_str(vp->method, sizeof(vp->method), (void *)method_ptr);
  }

  read_hprobe_std_string(ctx, RGW_HP_REQ_DTOR + 6, RGW_HP_REQ_DTOR + 7,
                         vp->bucket_name, RGW_BUCKET_NAME_LEN);
  read_hprobe_std_string(ctx, RGW_HP_REQ_DTOR + 8, RGW_HP_REQ_DTOR + 9,
                         vp->uri, RGW_URI_LEN);
  if (vp->uri[0] == '\0') {
    read_hprobe_std_string(ctx, RGW_HP_REQ_DTOR + 10, RGW_HP_REQ_DTOR + 11,
                           vp->uri, RGW_URI_LEN);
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
  if (read_hprobe_scalar_u32(ctx, RGW_HP_GC_ENTER, &idx) != 0)
    return 0;
  begin_bg_op(RGW_BG_GC, 0, (__s32)idx);
  return 0;
}

SEC("uprobe")
int uprobe_cls_refcount_put(struct pt_regs *ctx) {
  (void)ctx;
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp != NULL && vp->bg_type == RGW_BG_GC)
    vp->count++;
  return 0;
}

SEC("uretprobe")
int uretprobe_gc_process_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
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
  if (read_hprobe_varfield(ctx, RGW_HP_LC_SET + 2, &status, sizeof(status)) != 0)
    return 0;

  if (status == 1) {
    struct rgw_bg_v *vp = begin_bg_op(RGW_BG_LC, 1, -1);
    if (vp == NULL)
      return 0;
    read_hprobe_std_string(ctx, RGW_HP_LC_SET, RGW_HP_LC_SET + 1,
                           vp->target, RGW_BG_TARGET_LEN);
  } else if (status == 2 || status == 3) {
    struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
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
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_LC)
    return 0;
  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = -2;
  submit_bg_event(&key, vp);
  return 0;
}

static __always_inline bool is_reshard_worker_comm(void) {
  char comm[16] = {};
  bpf_get_current_comm(&comm, sizeof(comm));
  return comm[0] == 'r' && comm[1] == 'g' && comm[2] == 'w' &&
         comm[3] == '_' && comm[4] == 'r' && comm[5] == 'e' &&
         comm[6] == 's' && comm[7] == 'h' && comm[8] == 'a' &&
         comm[9] == 'r' && comm[10] == 'd';
}

static __always_inline struct rgw_reshard_active_v *ensure_reshard_active(
    struct rgw_bg_k *key, __u64 now) {
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, key);
  if (st != NULL)
    return st;
  bpf_map_update_elem(&reshard_active, key, &zero_reshard_active, 0);
  st = bpf_map_lookup_elem(&reshard_active, key);
  if (st != NULL) {
    st->start_stamp = now;
    st->phase = HAS_RESHARD_PROCESS_PROBE ? RGW_RESHARD_PHASE_INIT
                                          : RGW_RESHARD_PHASE_BLOCKING;
  }
  return st;
}

SEC("uprobe")
int uprobe_check_bucket_shards(struct pt_regs *ctx) {
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  bpf_map_update_elem(&reshard_check_scratch, &key, &zero_reshard_check, 0);
  struct rgw_reshard_check_v *chk =
      bpf_map_lookup_elem(&reshard_check_scratch, &key);
  if (chk == NULL)
    return 0;
  chk->stamp_ns = bpf_ktime_get_boot_ns();
  read_hprobe_std_string(ctx, RGW_HP_RESHARD_CHECK, RGW_HP_RESHARD_CHECK + 1,
                         chk->bucket, RGW_BUCKET_NAME_LEN);
  read_hprobe_scalar_u64(ctx, RGW_HP_RESHARD_CHECK + 2, &chk->num_objs);
  return 0;
}

SEC("uprobe")
int uprobe_add_bucket_to_reshard(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_QUEUED, now);
  if (e == NULL)
    return 0;

  read_hprobe_std_string(ctx, RGW_HP_RESHARD_ADD, RGW_HP_RESHARD_ADD + 1,
                         e->bucket, RGW_BUCKET_NAME_LEN);
  read_hprobe_varfield(ctx, RGW_HP_RESHARD_ADD + 2, &e->old_shards,
                       sizeof(e->old_shards));
  read_hprobe_scalar_u32(ctx, RGW_HP_RESHARD_ADD + 3, &e->new_shards);

  struct rgw_bg_k key = {.pid = e->pid, .tid = e->tid};
  struct rgw_reshard_check_v *chk =
      bpf_map_lookup_elem(&reshard_check_scratch, &key);
  if (chk != NULL) {
    if (now >= chk->stamp_ns && (now - chk->stamp_ns) < 5000000000ULL &&
        chk->bucket[0] == e->bucket[0] && chk->bucket[1] == e->bucket[1]) {
      e->count = chk->num_objs;
    }
    bpf_map_delete_elem(&reshard_check_scratch, &key);
  }

  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  return 0;
}

SEC("uprobe")
int uprobe_reshard_enter(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  bpf_map_update_elem(&reshard_active, &key, &zero_reshard_active, 0);
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, &key);
  if (st == NULL)
    return 0;

  st->start_stamp = now;
  st->in_process_entry = 1;
  st->phase = RGW_RESHARD_PHASE_INIT;
  read_hprobe_std_string(ctx, RGW_HP_RESHARD, RGW_HP_RESHARD + 1, st->bucket,
                         RGW_BUCKET_NAME_LEN);
  read_hprobe_varfield(ctx, RGW_HP_RESHARD + 2, &st->old_shards,
                       sizeof(st->old_shards));
  read_hprobe_varfield(ctx, RGW_HP_RESHARD + 3, &st->new_shards,
                       sizeof(st->new_shards));

  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_START, now);
  if (e != NULL) {
    e->phase = st->phase;
    e->old_shards = st->old_shards;
    e->new_shards = st->new_shards;
    __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  return 0;
}

SEC("uretprobe")
int uretprobe_reshard_exit(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, &key);
  if (st == NULL)
    return 0;

  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_DONE, now);
  if (e != NULL) {
    e->phase = st->phase;
    e->ret = (__s32)PT_REGS_RC(ctx);
    e->old_shards = st->old_shards;
    e->new_shards = st->new_shards;
    e->duration_ns = (now > st->start_stamp) ? (now - st->start_stamp) : 0;
    if (st->in_do_reshard)
      e->flags |= RGW_RESHARD_FLAG_DO_ENTERED;
    if (!st->in_process_entry)
      e->flags |= RGW_RESHARD_FLAG_MID_ATTACH;
    __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  bpf_map_delete_elem(&reshard_active, &key);
  return 0;
}

SEC("uprobe")
int uprobe_do_reshard_enter(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = ensure_reshard_active(&key, now);
  if (st == NULL)
    return 0;

  st->in_do_reshard = 1;
  __u32 cur_s = 0;
  __u32 tgt_s = 0;
  if (read_hprobe_varfield(ctx, RGW_HP_RESHARD_DO, &cur_s, sizeof(cur_s)) ==
          0 &&
      cur_s > 0) {
    st->old_shards = cur_s;
  }
  if (read_hprobe_varfield(ctx, RGW_HP_RESHARD_DO + 1, &tgt_s, sizeof(tgt_s)) ==
          0 &&
      tgt_s > 0) {
    st->new_shards = tgt_s;
  }

  if (!HAS_RESHARD_PROCESS_PROBE) {
    st->phase = RGW_RESHARD_PHASE_BLOCKING;
    struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_PHASE, now);
    if (e != NULL) {
      e->phase = RGW_RESHARD_PHASE_BLOCKING;
      e->old_shards = st->old_shards;
      e->new_shards = st->new_shards;
      if (!st->in_process_entry)
        e->flags |= RGW_RESHARD_FLAG_MID_ATTACH;
      __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
      bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
    }
  }
  return 0;
}

SEC("uretprobe")
int uretprobe_do_reshard_exit(struct pt_regs *ctx) {
  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, &key);
  if (st == NULL)
    return 0;

  st->phase = RGW_RESHARD_PHASE_COMMIT;
  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_PHASE, now);
  if (e != NULL) {
    e->phase = RGW_RESHARD_PHASE_COMMIT;
    e->ret = (__s32)PT_REGS_RC(ctx);
    e->old_shards = st->old_shards;
    e->new_shards = st->new_shards;
    if (!st->in_process_entry)
      e->flags |= RGW_RESHARD_FLAG_MID_ATTACH;
    __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  return 0;
}

SEC("uprobe")
int uprobe_reshard_process_enter(struct pt_regs *ctx) {
  __u8 stage = 0;
  if (read_hprobe_scalar_u8(ctx, RGW_HP_RESHARD_PROC, &stage) != 0)
    return 0;

  __u32 phase = RGW_RESHARD_PHASE_BLOCKING;
  if (stage == 2) {
    phase = RGW_RESHARD_PHASE_LOGRECORD;
  } else if (stage == 1) {
    phase = RGW_RESHARD_PHASE_BLOCKING;
  } else {
    return 0;
  }

  __u64 now = bpf_ktime_get_boot_ns();
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = ensure_reshard_active(&key, now);
  if (st == NULL)
    return 0;

  st->in_do_reshard = 1;
  st->phase = phase;

  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_PHASE, now);
  if (e != NULL) {
    e->phase = phase;
    e->old_shards = st->old_shards;
    e->new_shards = st->new_shards;
    if (!st->in_process_entry)
      e->flags |= RGW_RESHARD_FLAG_MID_ATTACH;
    __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  return 0;
}

SEC("uprobe")
int uprobe_bi_list_enter(struct pt_regs *ctx) {
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, &key);
  __u64 now = 0;
  if (st == NULL) {
    if (!is_reshard_worker_comm())
      return 0;
    now = bpf_ktime_get_boot_ns();
    st = ensure_reshard_active(&key, now);
    if (st == NULL)
      return 0;
    st->in_do_reshard = 1;
  } else {
    now = bpf_ktime_get_boot_ns();
  }

  st->batch_start_stamp = now;
  st->in_bi_list = 1;
  st->entries_size_addr =
      read_hprobe_varfield_addr(ctx, RGW_HP_RESHARD_BI_LIST + 2);
  st->is_truncated_addr = 0;
  read_hprobe_scalar_u64(ctx, RGW_HP_RESHARD_BI_LIST + 3,
                         &st->is_truncated_addr);
  __builtin_memset(st->batch_oid, 0, sizeof(st->batch_oid));
  read_hprobe_std_string(ctx, RGW_HP_RESHARD_BI_LIST,
                         RGW_HP_RESHARD_BI_LIST + 1, st->batch_oid,
                         RGW_BG_TARGET_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_bi_list_exit(struct pt_regs *ctx) {
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_reshard_active_v *st = bpf_map_lookup_elem(&reshard_active, &key);
  if (st == NULL || !st->in_bi_list)
    return 0;

  st->in_bi_list = 0;
  __u64 now = bpf_ktime_get_boot_ns();
  __u64 batch_keys = 0;
  if (st->entries_size_addr != 0)
    bpf_probe_read_user(&batch_keys, sizeof(batch_keys),
                        (void *)st->entries_size_addr);
  __u8 truncated = 0;
  if (st->is_truncated_addr != 0)
    bpf_probe_read_user(&truncated, sizeof(truncated),
                        (void *)st->is_truncated_addr);

  struct rgw_reshard_v *e = reserve_reshard_event(RGW_RESHARD_EV_BATCH, now);
  if (e != NULL) {
    e->phase = st->phase;
    e->ret = (__s32)PT_REGS_RC(ctx);
    e->old_shards = st->old_shards;
    e->new_shards = st->new_shards;
    e->count = batch_keys;
    e->duration_ns =
        (now > st->batch_start_stamp) ? (now - st->batch_start_stamp) : 0;
    if (truncated)
      e->flags |= RGW_RESHARD_FLAG_TRUNCATED;
    if (!st->in_process_entry)
      e->flags |= RGW_RESHARD_FLAG_MID_ATTACH;
    __builtin_memcpy(e->bucket, st->bucket, sizeof(e->bucket));
    __builtin_memcpy(e->detail, st->batch_oid, sizeof(e->detail));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  return 0;
}

static __always_inline bool is_client_op_rtti(const char *tname) {
  if (tname[0] == '9' && tname[1] == 'r' && tname[2] == 'e' &&
      tname[3] == 'q' && tname[4] == '_')
    return true;
  if (tname[0] == '_' && tname[1] == 'Z' && tname[2] == 'N')
    return true;
  if (tname[0] >= '0' && tname[0] <= '9') {
    if (tname[1] == 'R' && tname[2] == 'G' && tname[3] == 'W')
      return true;
    if (tname[1] >= '0' && tname[1] <= '9' &&
        tname[2] == 'R' && tname[3] == 'G' && tname[4] == 'W')
      return true;
  }
  return false;
}

SEC("uprobe")
int uprobe_block_while_resharding(struct pt_regs *ctx) {
  __u32 pid = get_pid();
  __u64 now = bpf_ktime_get_boot_ns();

  if (ENABLE_FG_EVENTS) {
    __u64 req_id = coro_lookup_req_id(pid, PT_REGS_SP(ctx));
    if (req_id != 0) {
      struct rgw_op_k fg_key = {.pid = pid, .pad = 0, .req_id = req_id};
      struct rgw_op_v *fg_vp = bpf_map_lookup_elem(&ops, &fg_key);
      if (fg_vp != NULL) {
        if (fg_vp->reshard_block_start == 0) {
          fg_vp->reshard_block_start = now;
          __s32 shard_id = -1;
          if (read_hprobe_varfield(ctx, RGW_HP_RESHARD_BLOCK, &shard_id,
                                   sizeof(shard_id)) == 0) {
            fg_vp->reshard_block_shard = shard_id;
          }
        }
        fg_vp->reshard_block_retries++;
      }
    }
  }

  if (!ENABLE_BG_EVENTS)
    return 0;

  __u64 dpp = 0;
  read_hprobe_scalar_u64(ctx, RGW_HP_RESHARD_BLOCK + 5, &dpp);
  if (dpp == 0)
    return 0;

  char rtti[RGW_OP_NAME_LEN] = {};
  capture_rtti_name_buf(rtti, sizeof(rtti), dpp);
  if (!is_client_op_rtti(rtti))
    return 0;

  __u64 cookie = dpp;

  struct rgw_reshard_blk_k bkey = {
      .pid = pid,
      .pad = 0,
      .cookie = cookie,
  };
  struct rgw_reshard_blk_v *blk = bpf_map_lookup_elem(&reshard_blocked, &bkey);
  __u32 retries = 1;
  __u64 start_stamp = now;

  if (blk == NULL) {
    bpf_map_update_elem(&reshard_blocked, &bkey, &zero_reshard_blk, 0);
    blk = bpf_map_lookup_elem(&reshard_blocked, &bkey);
    if (blk == NULL)
      return 0;
    blk->start_stamp = now;
    blk->retries = 1;
    blk->shard_id = -1;
    read_hprobe_varfield(ctx, RGW_HP_RESHARD_BLOCK, &blk->shard_id,
                         sizeof(blk->shard_id));
    read_hprobe_std_string(ctx, RGW_HP_RESHARD_BLOCK + 1,
                           RGW_HP_RESHARD_BLOCK + 2, blk->obj,
                           RGW_BG_TARGET_LEN);
    read_hprobe_std_string(ctx, RGW_HP_RESHARD_BLOCK + 3,
                           RGW_HP_RESHARD_BLOCK + 4, blk->bucket,
                           RGW_BUCKET_NAME_LEN);
    __builtin_memcpy(blk->op_name, rtti, sizeof(blk->op_name));
    __sync_fetch_and_add(&reshard_blocked_cnt, 1);
  } else {
    blk->retries++;
    retries = blk->retries;
    start_stamp = blk->start_stamp;
  }

  struct rgw_reshard_v *e =
      reserve_reshard_event(RGW_RESHARD_EV_CLIENT_BLOCKED, now);
  if (e != NULL) {
    e->shard_id = blk->shard_id;
    e->retries = retries;
    e->duration_ns = (now > start_stamp) ? (now - start_stamp) : 0;
    e->op_cookie = cookie;
    __builtin_memcpy(e->bucket, blk->bucket, sizeof(e->bucket));
    __builtin_memcpy(e->detail, blk->obj, sizeof(e->detail));
    __builtin_memcpy(e->op_name, blk->op_name, sizeof(e->op_name));
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  }
  return 0;
}

SEC("uprobe")
int uprobe_objexp_enter(struct pt_regs *ctx) {
  struct rgw_bg_v *vp = begin_bg_op(RGW_BG_OBJEXP, 1, -1);
  if (vp == NULL)
    return 0;
  read_hprobe_std_string(ctx, RGW_HP_OBJEXP, RGW_HP_OBJEXP + 1,
                         vp->target, RGW_BG_TARGET_LEN);
  read_hprobe_std_string(ctx, RGW_HP_OBJEXP + 2, RGW_HP_OBJEXP + 3,
                         vp->subtarget, RGW_BUCKET_NAME_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_objexp_exit(struct pt_regs *ctx) {
  return finish_bg_retprobe(ctx, RGW_BG_OBJEXP);
}

SEC("uprobe")
int uprobe_quota_sync_enter(struct pt_regs *ctx) {
  struct rgw_bg_v *vp = begin_bg_op(RGW_BG_QUOTA, 1, -1);
  if (vp == NULL)
    return 0;
  read_hprobe_std_string(ctx, RGW_HP_QUOTA, RGW_HP_QUOTA + 1,
                         vp->target, RGW_BG_TARGET_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_quota_sync_exit(struct pt_regs *ctx) {
  return finish_bg_retprobe(ctx, RGW_BG_QUOTA);
}

SEC("uprobe")
int uprobe_usage_flush_enter(struct pt_regs *ctx) {
  struct rgw_bg_v *vp = begin_bg_op(RGW_BG_USAGE, 1, -1);
  if (vp == NULL)
    return 0;
  read_hprobe_std_string(ctx, RGW_HP_USAGE, RGW_HP_USAGE + 1,
                         vp->target, RGW_BG_TARGET_LEN);
  return 0;
}

SEC("uretprobe")
int uretprobe_usage_flush_exit(struct pt_regs *ctx) {
  return finish_bg_retprobe(ctx, RGW_BG_USAGE);
}

SEC("uprobe")
int uprobe_notif_batch_enter(struct pt_regs *ctx) {
  char comm[16] = {};
  bpf_get_current_comm(&comm, sizeof(comm));
  if (comm[0] != 'n' || comm[1] != 'o' || comm[2] != 't' ||
      comm[3] != 'i' || comm[4] != 'f') {
    return 0;
  }

  struct rgw_bg_v *vp = begin_bg_op(RGW_BG_NOTIFY, 0, -1);
  if (vp == NULL)
    return 0;
  read_hprobe_std_string(ctx, RGW_HP_NOTIF_ENTER, RGW_HP_NOTIF_ENTER + 1,
                         vp->target, RGW_BG_TARGET_LEN);
  read_hprobe_std_string(ctx, RGW_HP_NOTIF_ENTER + 2, RGW_HP_NOTIF_ENTER + 3,
                         vp->subtarget, RGW_BUCKET_NAME_LEN);
  return 0;
}

SEC("uprobe")
int uprobe_notif_batch_done(struct pt_regs *ctx) {
  struct rgw_bg_k key = {.pid = get_pid(), .tid = get_tid()};
  struct rgw_bg_v *vp = bpf_map_lookup_elem(&bg_ops, &key);
  if (vp == NULL || vp->bg_type != RGW_BG_NOTIFY)
    return 0;

  __u64 cnt = 0;
  read_hprobe_scalar_u64(ctx, RGW_HP_NOTIF_DONE, &cnt);
  vp->count = cnt;
  vp->finish_stamp = bpf_ktime_get_boot_ns();
  vp->ret = 0;
  submit_bg_event(&key, vp);
  return 0;
}

SEC("uprobe")
int uprobe_reshard_wait(struct pt_regs *ctx) {
  if (!ENABLE_FG_EVENTS)
    return 0;
  __u32 pid = get_pid();
  __u64 req_id = coro_lookup_req_id(pid, PT_REGS_SP(ctx));
  if (req_id == 0)
    return 0;
  struct rgw_op_k fg_key = {.pid = pid, .pad = 0, .req_id = req_id};
  struct rgw_op_v *fg_vp = bpf_map_lookup_elem(&ops, &fg_key);
  if (fg_vp != NULL) {
    if (fg_vp->reshard_block_start == 0)
      fg_vp->reshard_block_start = bpf_ktime_get_boot_ns();
    fg_vp->reshard_waits++;
  }
  return 0;
}

SEC("uprobe")
int uprobe_spawn_call_enter(struct pt_regs *ctx) {
  if (!ENABLE_RADOS_OPS)
    return 0;
  __u32 pid = get_pid();
  __u64 arg = PT_REGS_PARM1(ctx);
  __u64 req_id = coro_lookup_req_id(pid, arg);
  if (req_id == 0)
    return 0;
  struct rgw_bg_k tkey = {.pid = pid, .tid = get_tid()};
  bpf_map_update_elem(&tid_active_req, &tkey, &req_id, 0);
  return 0;
}

SEC("uretprobe")
int uretprobe_spawn_call_exit(struct pt_regs *ctx) {
  (void)ctx;
  if (!ENABLE_RADOS_OPS)
    return 0;
  struct rgw_bg_k tkey = {.pid = get_pid(), .tid = get_tid()};
  bpf_map_delete_elem(&tid_active_req, &tkey);
  return 0;
}

SEC("uprobe")
int uprobe_rados_send_op(struct pt_regs *ctx) {
  if (!ENABLE_RADOS_OPS)
    return 0;

  __u64 op = fetch_register(ctx, SEND_OP_REG);
  if (op == 0)
    return 0;

  struct client_op_k key = {};
  RADOS_READ_OP(op, key.tid, OFF_TID);
  key.cid = radostrace_read_cid(ctx, SEND_THIS_REG);

  struct rgw_rados_op_v *existing = bpf_map_lookup_elem(&rados_ops, &key);
  if (existing != NULL) {
    if (existing->first_resend_stamp == 0)
      existing->first_resend_stamp = bpf_ktime_get_boot_ns();
    existing->resends++;
    radostrace_fill_target_and_acting(op, &existing->rados);
    return 0;
  }

  __u32 pid = get_pid();
  __u64 req_id = coro_lookup_req_id(pid, PT_REGS_SP(ctx));
  if (req_id == 0) {
    struct rgw_bg_k tkey = {.pid = pid, .tid = get_tid()};
    __u64 *rid = bpf_map_lookup_elem(&tid_active_req, &tkey);
    if (rid != NULL)
      req_id = *rid;
  }
  if (req_id == 0)
    return 0;

  bpf_map_update_elem(&rados_ops, &key, &zero_rgw_rados_op_v, 0);
  struct rgw_rados_op_v *val = bpf_map_lookup_elem(&rados_ops, &key);
  if (val == NULL)
    return 0;

  val->rgw_req_id = req_id;
  val->resends = 0;
  val->rados.cid = key.cid;
  val->rados.tid = key.tid;
  radostrace_fill_client_op(op, &val->rados);

  struct rgw_op_k fg_key = {.pid = pid, .pad = 0, .req_id = req_id};
  struct rgw_op_v *fg_vp = bpf_map_lookup_elem(&ops, &fg_key);
  if (fg_vp != NULL)
    fg_vp->rados_op_count++;

  return 0;
}

SEC("uprobe")
int uprobe_rados_finish_op(struct pt_regs *ctx) {
  if (!ENABLE_RADOS_OPS)
    return 0;

  __u64 op = fetch_register(ctx, FIN_OP_REG);
  if (op == 0)
    return 0;

  struct client_op_k key = {};
  RADOS_READ_OP(op, key.tid, OFF_TID);
  key.cid = radostrace_read_cid(ctx, FIN_THIS_REG);

  struct rgw_rados_op_v *val = bpf_map_lookup_elem(&rados_ops, &key);
  if (val == NULL)
    return 0;

  val->rados.finish_stamp = bpf_ktime_get_boot_ns();

  struct rgw_rados_op_v *e =
      bpf_ringbuf_reserve(&rb, sizeof(struct rgw_rados_op_v), 0);
  if (e != NULL) {
    *e = *val;
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  } else {
    count_rb_drop();
  }
  bpf_map_delete_elem(&rados_ops, &key);
  return 0;
}
