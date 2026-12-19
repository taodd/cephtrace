#define BPF_KERNEL_SPACE

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>

#include "bpf_ceph_types.h"
#include "bpf_utils.h"
// Reminding:  Use "swtich" statement in the bpf program might cause issues

// TODO: performance improvement: We can avoid fetching the common sturct multiple times for different var

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* LRU rather than plain HASH on purpose.
 *
 * An entry is inserted by uprobe_enqueue_op and deleted by a completion
 * probe (log_op_stats, log_subop_stats, repop_commit,
 * ec_submit_transaction).  Ops that finish without reaching any of them
 * leave their entry behind: failed reads (log_op_stats is only called for
 * result >= 0, so every -ENOENT read leaks), failed writes, the
 * reply_op_error paths, dup/resent ops answered from the pg log, and ops
 * dropped by can_discard_request.  Client tids are monotonic, so the
 * orphan handling in uprobe_enqueue_op never sees these keys again.
 *
 * With a plain HASH the leaked entries eventually fill the map, every later
 * bpf_map_update_elem fails with -E2BIG, and osdtrace silently stops
 * emitting events until it is restarted.
 *
 * An LRU hash evicts instead of rejecting.  Lookups set the reference bit,
 * so ops still moving through the probes are kept over leaked entries that
 * are never touched again.  An op that sits untouched long enough while the
 * map is under pressure (e.g. waiting in the op queue) can still be evicted
 * and go missing from the output, and eviction can start before max_entries
 * is reached because of the per-CPU free lists.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct op_k);
  __type(value, struct op_v);
  __uint(max_entries, 8192); // minimum; scaled with CPU count before load
} ops SEC(".maps");

/* ptid_opk and ctx_opk also use LRU hashes sized to match ops:
 *
 * - ctx_opk holds every BlueStore TransContext between _txc_calc_cost (on the
 *   OSD worker threads) and _txc_state_proc(STATE_KV_SUBMITTED) (on the single
 *   bstore_kv_sync thread after RocksDB batch commit).  Under concurrent write
 *   load (or when tracing multiple OSDs with -a), easily more than 128
 *   TransContexts are in flight simultaneously.  With a 128-entry plain hash,
 *   bpf_map_update_elem(&ctx_opk, ...) fails with -E2BIG while
 *   uprobe_queue_transactions has already recorded queue_transaction_stamp > 0,
 *   leaving kv_committed_stamp == 0 and underflowing bluestore_lat and prepare
 *   to ~2^64 / 1000 us.
 *
 * - ptid_opk is keyed by worker thread ID (bpf_get_current_pid_tgid()).  Reads,
 *   failed ops, and delayed ops insert into ptid_opk in uprobe_dequeue_op
 *   without reaching _txc_calc_cost, and tracing multiple OSDs on one host can
 *   span more than 128 OSD worker threads across process restarts.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u64);
  __type(value, struct op_k);
  __uint(max_entries, 8192);
} ptid_opk SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct ctx_k);
  __type(value, struct op_k);
  __uint(max_entries, 8192);
} ctx_opk SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps"); // all submits use BPF_RB_NO_WAKEUP; userspace drains periodically

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} rb_drops SEC(".maps"); // events lost to a full ring buffer; reported by userspace at exit

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, int);
  __type(value, struct VarField);
  __uint(max_entries, 8192);
} hprobes SEC(".maps");

// struct op_v no longer fits on the BPF stack after adding object_name.
static struct op_v zero_op_v = {};

static __always_inline void count_rb_drop(void) {
  __u32 zero = 0;
  __u64 *cnt = bpf_map_lookup_elem(&rb_drops, &zero);
  if (NULL != cnt)
    (*cnt)++;
}

static __always_inline int read_hprobe_varfield(struct pt_regs *ctx, int varid, void *dst, size_t size) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (NULL != vf) {
    __u64 v = fetch_register(ctx, vf->varloc.reg);
    __u64 addr = fetch_var_member_addr(v, vf);
    bpf_probe_read_user(dst, size, (void *)addr);
    return 0;
  }
  bpf_printk("got NULL vf at varid %d\n", varid);
  return -1;
}

// Like read_hprobe_varfield but silent when the varid is absent, for
// optional fields that older DWARF JSON exports do not carry -- the
// per-invocation bpf_printk would otherwise fire on every traced op.
static __always_inline int read_hprobe_varfield_opt(struct pt_regs *ctx, int varid, void *dst, size_t size) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (NULL == vf)
    return -1;
  __u64 v = fetch_register(ctx, vf->varloc.reg);
  __u64 addr = fetch_var_member_addr(v, vf);
  if (addr == 0)
    return -1;
  bpf_probe_read_user(dst, size, (void *)addr);
  return 0;
}

static __always_inline int read_hprobe_utime(struct pt_regs *ctx, int varid, __u64 *nsec_dst) {
  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (NULL != vf) {
    __u64 v = fetch_register(ctx, vf->varloc.reg);
    __u64 addr = fetch_var_member_addr(v, vf);
    struct utime_t stamp;
    bpf_probe_read_user(&stamp.sec, sizeof(stamp.sec), (void *)addr);
    bpf_probe_read_user(&stamp.nsec, sizeof(stamp.nsec), (void *)(addr + 4));
    *nsec_dst = to_nsec(&stamp);
    return 0;
  }
  bpf_printk("got NULL vf at varid %d\n", varid);
  return -1;
}

// Set by userspace before BPF load. OSDOp changed size in Squid when
// buffer::list became smaller; ceph_osd_op remains the first member.
const volatile __u32 CEPH_OSD_OP_SIZE = 0;
const volatile __u32 CEPH_OSD_OP_BUFFER_CARRIAGE_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_CLS_CLASS_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_CLS_METHOD_OFFSET = 0;
const volatile __u64 LATENCY_THRESHOLD_NS = 0;
const volatile __u64 BOOTSTAMP_NS = 0;

static __always_inline void capture_decoded_osd_ops(
    struct op_v *vp, __u64 ops_start, __u64 ops_finish)
{
  if (vp == NULL || CEPH_OSD_OP_SIZE == 0 || ops_start == 0 ||
      ops_finish < ops_start)
    return;

  __u64 ops_bytes = ops_finish - ops_start;
  vp->detail_ops_total = ops_bytes / CEPH_OSD_OP_SIZE;
#pragma unroll
  for (__u32 i = 0; i < MAX_DETAIL_OPS; ++i) {
    if (i >= vp->detail_ops_total)
      break;
    __u64 op_addr = ops_start + i * CEPH_OSD_OP_SIZE;
    __u16 opcode = 0;
    bpf_probe_read_user(&opcode, sizeof(opcode), (void *)op_addr);
    vp->detail_ops[i] = opcode;

    if (ceph_osd_op_call(opcode)) {
      __builtin_memset(&vp->cls_ops[i], 0, sizeof(vp->cls_ops[i]));
      __u8 cls_len = 0;
      __u8 method_len = 0;
      bpf_probe_read_user(&cls_len, sizeof(cls_len),
                          (void *)(op_addr + CEPH_OSD_OP_CLS_CLASS_OFFSET));
      bpf_probe_read_user(&method_len, sizeof(method_len),
                          (void *)(op_addr + CEPH_OSD_OP_CLS_METHOD_OFFSET));

      __u64 node = 0;
      bpf_probe_read_user(&node, sizeof(node),
                          (void *)(op_addr + CEPH_OSD_OP_BUFFER_CARRIAGE_OFFSET - 16));

      __u64 raw = 0;
      __u32 off = 0;
      bpf_probe_read_user(&raw, sizeof(raw), (void *)(node + 8));
      bpf_probe_read_user(&off, sizeof(off), (void *)(node + 16));

      __u64 data = 0;
      bpf_probe_read_user(&data, sizeof(data), (void *)(raw + 32));

      __u64 str_start = data + off;
      __u8 clen = cls_len & 15;
      __u8 mlen = method_len & 31;
      bpf_probe_read_user(vp->cls_ops[i].cls_name, clen, (void *)str_start);
      bpf_probe_read_user(vp->cls_ops[i].method_name, mlen,
                          (void *)(str_start + cls_len));
    }
    vp->detail_ops_captured++;
  }
}

SEC("uprobe")
int uprobe_enqueue_op(struct pt_regs *ctx) {
  int varid = 0;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));

  __u16 op_type = 0;
  read_hprobe_varfield(ctx, varid++, &op_type, sizeof(op_type));
  if (op_type != MSG_OSD_OP && op_type != MSG_OSD_REPOP) {
    bpf_printk("uprobe_enqueue_op got a non osdop/osdrepop %d, ignore\n", op_type);
    return 0;
  }

  if (read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner)) != 0)
    return 0;

  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  /* Retry detection.
   *
   * If an entry for (pid, owner, tid) is already in the map, an earlier
   * op with the same key is still in flight (its completion uprobe has
   * not fired yet) -- this is a client-side retry of an op the OSD is
   * still processing.  Without this guard, the bpf_map_update_elem call
   * below would overwrite the original's tracking with a freshly-memset
   * record; when the original later completes, log_op_stats picks up
   * the retry's record (deq == 0, every per-stage latency == 0, peer
   * slots reset to -1) and emits nonsense -- queue_lat in particular
   * underflows to ~UINT64_MAX because deq is zero while enq is the
   * retry's bpf_ktime_get_boot_ns().
   *
   * Ceph handles retries via PrimaryLogPG::already_complete() inside
   * do_op, so skipping the BPF update has no effect on what Ceph
   * reports to the client -- it only preserves our tracking of the
   * original op so its log_op_stats emission is well-formed.
   *
   * An age threshold separates a true retry (in-flight original) from
   * an orphan (entry left behind because some completion uprobe was
   * missed for an earlier op).  5 s is much longer than any healthy op
   * takes but well below the time it would take a tid to be legitimately
   * reused via a client session reset.  Orphans older than that are
   * cleaned up by falling through to the overwrite.
   */
  struct op_v *existing = bpf_map_lookup_elem(&ops, &key);
  if (existing != NULL) {
    __u64 age_ns = bpf_ktime_get_boot_ns() - existing->enqueue_stamp;
    if (age_ns < 5000000000ULL) {
      bpf_printk("uprobe_enqueue_op: retry detected, preserving original tracking (client=%lld tid=%lld age_ns=%llu)\n",
                 key.owner, key.tid, age_ns);
      return 0;
    }
    bpf_printk("uprobe_enqueue_op: orphan cleanup, overwriting stale entry (client=%lld tid=%lld age_ns=%llu)\n",
               key.owner, key.tid, age_ns);
  }

  bpf_map_update_elem(&ops, &key, &zero_op_v, 0);
  struct op_v *value = bpf_map_lookup_elem(&ops, &key);
  if (value == NULL)
    return 0;

  value->enqueue_stamp = bpf_ktime_get_boot_ns();
  value->pid = key.pid;
  value->tid = key.tid;
  value->owner = key.owner;
  value->op_type = op_type;
  value->pi.peer1 = -1;
  value->pi.peer2 = -1;

  if (read_hprobe_utime(ctx, varid++, &value->recv_stamp) != 0 ||
      read_hprobe_utime(ctx, varid++, &value->throttle_stamp) != 0 ||
      read_hprobe_utime(ctx, varid++, &value->recv_complete_stamp) != 0 ||
      read_hprobe_utime(ctx, varid++, &value->dispatch_stamp) != 0) {
    bpf_map_delete_elem(&ops, &key);
  }
  return 0;
}

SEC("uprobe")
int uprobe_dequeue_op(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_dequeue_op\n");

  __u64 ptid = bpf_get_current_pid_tgid();
  bpf_map_delete_elem(&ptid_opk, &ptid);

  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  int varid = 10;

  __u16 op_type = 0;
  read_hprobe_varfield(ctx, varid++, &op_type, sizeof(op_type));
  if (op_type != MSG_OSD_OP && op_type != MSG_OSD_REPOP) {
    bpf_printk("uprobe_dequeue_op got non osdop or repop type %d, ignore\n", op_type);
    return 0;
  }

  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  bpf_printk("Entered into uprobe_dequeue_op key owner %lld, tid %lld\n",
             key.owner, key.tid);

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL == vp) {
    bpf_printk("uprobe_dequeue_op, no previous enqueue_op info, owner %lld, tid %lld\n", key.owner, key.tid);
    return 0;
  }

  if (vp->dequeue_stamp == 0)
    vp->dequeue_stamp = bpf_ktime_get_boot_ns();

  __u64 m_pool = 0;
  if (read_hprobe_varfield(ctx, varid++, &m_pool, sizeof(m_pool)) != 0)
    return 0;
  vp->m_pool = m_pool;

  __u32 m_seed = 0;
  if (read_hprobe_varfield(ctx, varid++, &m_seed, sizeof(m_seed)) != 0)
    return 0;
  vp->m_seed = m_seed;

  // Primary client writes (MSG_OSD_OP) always pass through
  // ReplicatedBackend::submit_transaction right before queueing their
  // BlueStore transaction, whereas reads, failed/noop ops, duplicate retries,
  // and delayed ops (e.g. waiting for rw locks) return without calling
  // BlueStore::queue_transactions. Bind ptid_opk here only for replica subops
  // (MSG_OSD_REPOP), which go directly from do_repop to queue_transactions.
  if (op_type == MSG_OSD_REPOP && vp->queue_transaction_stamp == 0)
    bpf_map_update_elem(&ptid_opk, &ptid, &key, 0);

  return 0;
}

SEC("uprobe")
int uprobe_execute_ctx(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_execute_ctx\n");

  int varid = 20;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  bpf_printk("Entered into uprobe_execute_ctx key owner %lld, tid %lld \n",
             key.owner, key.tid);

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL != vp) {
    vp->execute_ctx_stamp = bpf_ktime_get_boot_ns();
  } else {
    bpf_printk(
        "uprobe_execute_ctx, no previous op info, owner %lld, tid %lld\n",
        key.owner, key.tid);
    return 0;
  }

  // ctx->ops points at the fully decoded std::vector<OSDOp>. Read its start
  // and finish pointers, then sample the bounded opcode prefix.
  int ops_varid = 24;
  if (CEPH_OSD_OP_SIZE != 0) {
    __u64 ops_start = 0;
    if (read_hprobe_varfield(ctx, ops_varid++, &ops_start,
                             sizeof(ops_start)) == 0 &&
        ops_start != 0) {
      __u64 ops_finish = 0;
      if (read_hprobe_varfield(ctx, ops_varid, &ops_finish,
                               sizeof(ops_finish)) == 0)
        capture_decoded_osd_ops(vp, ops_start, ops_finish);
    }
  }

  __u64 name_len = 0;
  if (read_hprobe_varfield(ctx, varid++, &name_len, sizeof(name_len)) != 0)
    return 0;

  __u64 str_addr = 0;
  if (read_hprobe_varfield(ctx, varid++, &str_addr, sizeof(str_addr)) != 0)
    return 0;
  if (str_addr == 0 || name_len == 0)
    return 0;

  __u32 len = name_len;
  if (len > OBJECT_NAME_LEN - 1)
    len = OBJECT_NAME_LEN - 1;
  bpf_probe_read_user(vp->object_name, len & (OBJECT_NAME_LEN - 1),
                      (void *)str_addr);

  return 0;
}

SEC("uprobe")
int uprobe_submit_transaction(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_submit_transaction\n");

  __u64 ptid = bpf_get_current_pid_tgid();
  int varid = 30;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0) {
    bpf_map_delete_elem(&ptid_opk, &ptid);
    return 0;
  }

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);

  bpf_printk(
      "Entered into uprobe_submit_transaction key owner %lld, tid %lld, op "
      "%llx\n",
      key.owner, key.tid, vp);
  if (NULL != vp) {
    vp->submit_transaction_stamp = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&ptid_opk, &ptid, &key, 0);
  } else {
    bpf_map_delete_elem(&ptid_opk, &ptid);
    bpf_printk(
        "uprobe_submit_transaction, no previous op info, owner %lld, tid "
        "%lld\n",
        key.owner, key.tid);
  }
  return 0;
}

SEC("uprobe")
int uprobe_queue_transactions(struct pt_regs *ctx) {
  (void)ctx;
  bpf_printk("Entered into uprobe_queue_transactions\n");
  __u64 ptid = bpf_get_current_pid_tgid();
  struct op_k *key = bpf_map_lookup_elem(&ptid_opk, &ptid);

  if (NULL != key) {
    struct op_v *vp = bpf_map_lookup_elem(&ops, key);
    if (NULL != vp) {
      if (vp->queue_transaction_stamp == 0 && vp->aio_submit_stamp == 0 &&
          vp->kv_committed_stamp == 0) {
        vp->queue_transaction_stamp = bpf_ktime_get_boot_ns();
      } else {
        bpf_map_delete_elem(&ptid_opk, &ptid);
      }
    } else {
      bpf_map_delete_elem(&ptid_opk, &ptid);
      bpf_printk(
          "uprobe_queue_transaction, no previous key matched owner %lld, tid "
          "%lld\n",
          key->owner, key->tid);
    }
  } else {
    bpf_printk("uprobe_queue_transaction, no previous ptid matched %d\n", ptid);
  }
  return 0;
}

SEC("uprobe")
int uprobe_do_write(struct pt_regs *ctx) {
  (void)ctx;
  bpf_printk("Entered into uprobe_do_write\n");
  __u64 ptid = bpf_get_current_pid_tgid();
  struct op_k *key = bpf_map_lookup_elem(&ptid_opk, &ptid);
  if (NULL != key) {
    struct op_v *vp = bpf_map_lookup_elem(&ops, key);
    if (NULL != vp) {
      if (vp->do_write_stamp == 0)
        vp->do_write_stamp = bpf_ktime_get_boot_ns();
    } else {
      bpf_printk(
          "uprobe_do_write, no previous key matched owner %lld, tid %lld\n",
          key->owner, key->tid);
    }
  } else {
    bpf_printk("uprobe_do_write, no previous tid matched %d\n", ptid);
  }
  return 0;
}

SEC("uprobe")
int uprobe_wctx_finish(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_wctx_finish\n");
  __u64 ptid = bpf_get_current_pid_tgid();
  struct op_k *key = bpf_map_lookup_elem(&ptid_opk, &ptid);
  if (NULL != key) {
    struct op_k op_key = *key;
    bpf_map_delete_elem(&ptid_opk, &ptid);
    struct op_v *vp = bpf_map_lookup_elem(&ops, &op_key);
    if (NULL != vp) {
      if (vp->aio_submit_stamp != 0 || vp->kv_committed_stamp != 0)
        return 0;
      vp->wctx_finish_stamp = bpf_ktime_get_boot_ns();
      int varid = 60;
      __u32 seqid = 0;
      if (read_hprobe_varfield(ctx, varid++, &seqid, sizeof(seqid)) != 0) return 0;
      __u64 start = 0;
      if (read_hprobe_varfield(ctx, varid++, &start, sizeof(start)) != 0) return 0;

      struct ctx_k ck;
      ck.seqid = seqid;
      ck.start_stamp = start; 
      ck.pid = get_pid(); 

      bpf_map_update_elem(&ctx_opk, &ck, &op_key, 0);
    } else {
      bpf_printk(
          "uprobe_wctx_finish, no previous key matched owner %lld, tid %lld\n",
          op_key.owner, op_key.tid);
    }
  } else {
    bpf_printk("uprobe_wctx_finish, no previous tid matched %d\n", ptid);
  }
  return 0;
}

SEC("uprobe")
int uprobe_txc_state_proc(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_txc_state_proc\n");
  int varid = 70;
  __u32 seqid = 0;
  if (read_hprobe_varfield(ctx, varid++, &seqid, sizeof(seqid)) != 0) return 0;

  __u64 start = 0;
  if (read_hprobe_varfield(ctx, varid++, &start, sizeof(start)) != 0) return 0;

  struct ctx_k ck;
  ck.seqid = seqid;
  ck.start_stamp = start; 
  ck.pid = get_pid(); 
  struct op_k *key = bpf_map_lookup_elem(&ctx_opk, &ck);
  if (NULL == key) {
    bpf_printk("uprobe_txc_state_proc got NULL key at ck %lld %lld %lld\n", ck.seqid, ck.start_stamp, ck.pid);
    return 0;
  }
  __u32 state = 0;
  if (read_hprobe_varfield(ctx, varid++, &state, sizeof(state)) != 0) return 0;

  struct op_v *vp = bpf_map_lookup_elem(&ops, key);
  if (NULL == vp) return 0;

  struct VarField *vf = bpf_map_lookup_elem(&hprobes, &varid);
  if (NULL == vf) return 0;
  __u64 v = fetch_register(ctx, vf->varloc.reg);

  if (state == 0) {  // STATE_PREPARE
    vp->aio_submit_stamp = bpf_ktime_get_boot_ns();
    __u64 pending_addr = fetch_var_member_addr(v, vf);
    int pending_num = 0;
    bpf_probe_read_user(&pending_num, sizeof(pending_num), (void *)pending_addr);
    vp->aio_size = pending_num;
    if (pending_num == 0)
      vp->aio_done_stamp = vp->aio_submit_stamp;
    bpf_printk("uprobe_txc_state_proc owner %lld tid %lld aio_submit_stamp = %lld", key->owner, key->tid, vp->aio_submit_stamp);
  } else if (state == 1) {  // STATE_AIO_WAIT
    vp->aio_done_stamp = bpf_ktime_get_boot_ns();
    bpf_printk("uprobe_txc_state_proc owner %lld tid %lld aio_done_stamp = %lld", key->owner, key->tid, vp->aio_done_stamp);
  } else if (state == 2) {  // STATE_IO_DONE sending to kv queue
    vp->kv_submit_stamp = bpf_ktime_get_boot_ns();
    bpf_printk("uprobe_txc_state_proc owner %lld tid %lld kv_submit_stamp = %lld", key->owner, key->tid, vp->kv_submit_stamp);
  } else if (state == 4) {  // STATE_KV_SUBMITTED
    vp->kv_committed_stamp = bpf_ktime_get_boot_ns();
    bpf_printk("uprobe_txc_state_proc owner %lld tid %lld kv_committed_stamp = %lld", key->owner, key->tid, vp->kv_committed_stamp);
    bpf_map_delete_elem(&ctx_opk, &ck);
  }

  return 0;
}

SEC("uprobe")
int uprobe_log_op_stats(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_log_op_stats\n");
  int varid = 210;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL != vp) {
    vp->reply_stamp = bpf_ktime_get_boot_ns();
    vp->wb = PT_REGS_PARM3(ctx);
    vp->rb = PT_REGS_PARM4(ctx);
    struct op_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct op_v), 0);
    if (NULL == e) {
      count_rb_drop();
      bpf_map_delete_elem(&ops, &key);
      return 0;
    }
    *e = *vp;
    bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
  } else {
    bpf_printk(
        "uprobe_log_op_stats, no previous op info, owner %lld, tid %lld\n",
        key.owner, key.tid);
  }

  bpf_map_delete_elem(&ops, &key);
  return 0;
}

// Varid layout for PrimaryLogPG::log_op_stats (base 210), in declaration
// order of its varpath list in osdtrace.cc:
//   +0 owner  +1 tid  +2 inb  +3 outb  +4 recv_stamp  +5 header.type
//   +6 pg m_pool  +7 pg m_seed  +8 object-name len  +9 object-name data ptr
//   +10 MOSDOp::ops _M_start  +11 _M_finish
// Slots 0..5 preserve the legacy layout so embedded and previously exported
// 6-entry DWARF JSONs continue to work; varids 6..11 may be absent on older
// JSONs and degrade cleanly to zeroed fields without dropping the event.
SEC("uprobe")
int uprobe_log_op_stats_v2(struct pt_regs *ctx) {
  int base_varid = 210;
  __u64 recv_stamp = 0;
  if (read_hprobe_utime(ctx, base_varid + 4, &recv_stamp) != 0 || recv_stamp == 0) {
    return 0;
  }

  __u64 reply_stamp = bpf_ktime_get_boot_ns();

  // In-kernel Tail-Latency Filter:
  // If a latency threshold was configured (-l <ms>), calculate latency in-kernel.
  // recv_stamp is in realtime nsec; convert using BOOTSTAMP_NS offset.
  if (LATENCY_THRESHOLD_NS > 0) {
    __u64 op_lat_ns = 0;
    if (recv_stamp > BOOTSTAMP_NS) {
      __u64 recv_boot_ns = recv_stamp - BOOTSTAMP_NS;
      if (reply_stamp > recv_boot_ns)
        op_lat_ns = reply_stamp - recv_boot_ns;
    }
    if (op_lat_ns < LATENCY_THRESHOLD_NS) {
      return 0; // Fast path: skip expensive DWARF pointer chasing and ring buffer reserve/submit
    }
  }

  __u64 owner = 0;
  __u64 tid = 0;
  read_hprobe_varfield(ctx, base_varid, &owner, sizeof(owner));
  if (read_hprobe_varfield(ctx, base_varid + 1, &tid, sizeof(tid)) != 0) {
    return 0;
  }

  __u16 op_type = 0;
  if (read_hprobe_varfield(ctx, base_varid + 5, &op_type, sizeof(op_type)) != 0) {
    return 0;
  }

  __u32 pid = get_pid();
  __u64 wb = PT_REGS_PARM3(ctx);
  __u64 rb_bytes = PT_REGS_PARM4(ctx);

  // Slow / matched operation: reserve ring buffer and populate event
  struct op_v *op = bpf_ringbuf_reserve(&rb, sizeof(struct op_v), 0);
  if (op == NULL) {
    count_rb_drop();
    return 0;
  }
  *op = zero_op_v;

  op->owner = owner;
  op->tid = tid;
  op->pid = pid;
  op->reply_stamp = reply_stamp;
  op->wb = wb;
  op->rb = rb_bytes;
  op->recv_stamp = recv_stamp;
  op->op_type = op_type;

  // Optional detail fields (pg, object name, decoded osd ops).  These run
  // only after the latency-threshold gate, so the -l fast path is
  // unaffected.  The MOSDOp casts are only valid for client ops.
  if (op_type == MSG_OSD_OP) {
    read_hprobe_varfield_opt(ctx, base_varid + 6, &op->m_pool, sizeof(op->m_pool));
    read_hprobe_varfield_opt(ctx, base_varid + 7, &op->m_seed, sizeof(op->m_seed));

    __u64 name_len = 0;
    __u64 str_addr = 0;
    if (read_hprobe_varfield_opt(ctx, base_varid + 8, &name_len, sizeof(name_len)) == 0 &&
        read_hprobe_varfield_opt(ctx, base_varid + 9, &str_addr, sizeof(str_addr)) == 0 &&
        name_len > 0 && str_addr != 0) {
      __u32 len = name_len;
      if (len > OBJECT_NAME_LEN - 1)
        len = OBJECT_NAME_LEN - 1;
      bpf_probe_read_user(op->object_name, len & (OBJECT_NAME_LEN - 1),
                          (void *)str_addr);
    }

    if (CEPH_OSD_OP_SIZE != 0) {
      __u64 ops_start = 0;
      if (read_hprobe_varfield_opt(ctx, base_varid + 10, &ops_start,
                                   sizeof(ops_start)) == 0 &&
          ops_start != 0) {
        __u64 ops_finish = 0;
        if (read_hprobe_varfield_opt(ctx, base_varid + 11, &ops_finish,
                                     sizeof(ops_finish)) == 0)
          capture_decoded_osd_ops(op, ops_start, ops_finish);
      }
    }
  }

  bpf_ringbuf_submit(op, BPF_RB_NO_WAKEUP);
  return 0;
}

SEC("uprobe")
int uprobe_generate_subop(struct pt_regs *ctx)
{
  bpf_printk("Entered into uprobe_generate_subop\n");
  int varid = 100;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL) {
    bpf_printk("uprobe_generate_subop got NULL vp for client %lld, tid %lld\n", key.owner, key.tid);
    return 0;
  }

  int peer_id = 0;
  if (read_hprobe_varfield(ctx, varid++, &peer_id, sizeof(peer_id)) == 0) {
    if (vp->pi.peer1 == -1) {
      vp->pi.peer1 = peer_id;
    } else {
      vp->pi.peer2 = peer_id;
    }
  } else {
    return 0;
  }
  vp->pi.sent_stamp = bpf_ktime_get_boot_ns();

  return 0;
}

SEC("uprobe")
int uprobe_do_repop_reply(struct pt_regs *ctx)
{
  bpf_printk("Entered into uprobe_do_repop_reply\n");
  int varid = 110;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  int osdid = -1;
  if (read_hprobe_varfield(ctx, varid++, &osdid, sizeof(osdid)) != 0)
    return 0;

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL != vp) {
    if (osdid == vp->pi.peer1)
      vp->pi.recv_stamp1 = bpf_ktime_get_boot_ns();
    else if (osdid == vp->pi.peer2)
      vp->pi.recv_stamp2 = bpf_ktime_get_boot_ns();
  } else {
    bpf_printk("uprobe_do_repop_reply unable to get op_v for client %lld, tid %lld\n", key.owner, key.tid);  
  }
  return 0;
}

SEC("uprobe")
int uprobe_mark_flag_point_string(struct pt_regs *ctx)
{
  bpf_printk("Entered into mark_flag_point_string\n");
  int varid = 120;
  __u8 flag = PT_REGS_PARM2(ctx);
  bpf_printk("flag is %d\n", flag);
  if(!(flag & flag_delayed))
    return 0;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  ++varid;
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL) 
    return 0;

  __u32 len = 0;
  if (read_hprobe_varfield(ctx, varid++, &len, sizeof(len)) != 0)
    return 0;
  
  __u32 idx = vp->di.cnt;

  __u64 str_addr = 0;
  if (read_hprobe_varfield(ctx, varid++, &str_addr, sizeof(str_addr)) != 0)
    return 0;

  if (idx >= 5 || len >= 32)
    return 0;
  bpf_probe_read_user(vp->di.delays[idx], len, (void *)str_addr);
  vp->di.cnt++;
  return 0;
}

SEC("uprobe")
int uprobe_log_latency(struct pt_regs *ctx)
{
  bpf_printk("Entered into log_latency\n");
  int varid = 130;
  struct bluestore_lat_v bsl;
  __builtin_memset(&bsl, 0, sizeof(bsl));

  bpf_probe_read_user_str(bsl.name, sizeof(bsl.name), (void *)PT_REGS_PARM2(ctx));

  ++varid;
  if (read_hprobe_varfield(ctx, varid, &bsl.lat, sizeof(bsl.lat)) != 0)
    return 0;

  bsl.pid = get_pid();

  struct bluestore_lat_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct bluestore_lat_v), 0);
  if (NULL == e) {
    count_rb_drop();
    return 0;
  }
  *e = bsl;
  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);

  return 0;
}

SEC("uprobe")
int uprobe_log_subop_stats(struct pt_regs *ctx)
{
  bpf_printk("Entered into log_subop_stats\n");
  int varid = 140;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL == vp) return 0; 

  __u64 len = 0;
  if (read_hprobe_varfield(ctx, varid++, &len, sizeof(len)) != 0) {
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }

  vp->wb = len;
  vp->reply_stamp = bpf_ktime_get_boot_ns();

  struct op_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct op_v), 0);
  if (NULL == e) {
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
int uprobe_ec_submit_transaction(struct pt_regs *ctx) {
  bpf_printk("Entered into uprobe_ec_submit_transaction\n");

  int varid = 150;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL != vp) {
    bpf_map_delete_elem(&ops, &key);
  }
  return 0;
}

SEC("uprobe")
int uprobe_txc_calc_cost(struct pt_regs *ctx)
{
  bpf_printk("Entered into _tcx_calc_cost\n");
  __u64 ptid = bpf_get_current_pid_tgid();
  struct op_k *key = bpf_map_lookup_elem(&ptid_opk, &ptid);
  if (NULL != key) {
    struct op_k op_key = *key;
    bpf_map_delete_elem(&ptid_opk, &ptid);
    struct op_v *vp = bpf_map_lookup_elem(&ops, &op_key);
    if (NULL != vp) {
      if (vp->aio_submit_stamp != 0 || vp->kv_committed_stamp != 0)
        return 0;
      int varid = 160;
      __u32 seqid = 0;
      if (read_hprobe_varfield(ctx, varid++, &seqid, sizeof(seqid)) != 0) return 0;
      __u64 start = 0;
      if (read_hprobe_varfield(ctx, varid++, &start, sizeof(start)) != 0) return 0;

      struct ctx_k ck;
      ck.seqid = seqid;
      ck.start_stamp = start; 
      ck.pid = get_pid(); 

      bpf_map_update_elem(&ctx_opk, &ck, &op_key, 0);
    } else {
      bpf_printk(
          "txc_calc_cost, no previous key matched owner %lld, tid %lld\n",
          op_key.owner, op_key.tid);
    }
  } else {
    bpf_printk("txc_calc_cost, no previous tid matched %d\n", ptid);
  }

  return 0;
}

SEC("uprobe")
int uprobe_repop_commit(struct pt_regs *ctx)
{
  bpf_printk("Entered into repop_commit\n");
  int varid = 170;
  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (NULL == vp) { 
    bpf_printk("repop_commit got NULL val at key client %lld tid %lld\n", key.owner, key.tid);
    return 0; 
  }

  __u64 len = 0;
  if (read_hprobe_varfield(ctx, varid++, &len, sizeof(len)) != 0) {
    bpf_map_delete_elem(&ops, &key);
    return 0;
  }

  vp->wb = len;
  vp->reply_stamp = bpf_ktime_get_boot_ns();

  // MOSDRepOp::poid is populated by finish_decode() in do_repop(), before
  // repop_commit runs.  The userspace resolver lowers the Message* downcast
  // in these varpaths to ordinary offsets and pointer dereferences.
  __u64 name_len = 0;
  if (read_hprobe_varfield(ctx, varid++, &name_len, sizeof(name_len)) == 0 &&
      name_len > 0) {
    __u64 str_addr = 0;
    if (read_hprobe_varfield(ctx, varid++, &str_addr, sizeof(str_addr)) == 0 &&
        str_addr != 0) {
      __u32 name_read_len = name_len;
      if (name_read_len > OBJECT_NAME_LEN - 1)
        name_read_len = OBJECT_NAME_LEN - 1;
      bpf_probe_read_user(vp->object_name,
                          name_read_len & (OBJECT_NAME_LEN - 1),
                          (void *)str_addr);
    }
  }

  struct op_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct op_v), 0);
  if (NULL == e) {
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
int uprobe_mark_flag_point(struct pt_regs *ctx)
{
  bpf_printk("Entered into mark_flag_point\n");
  int varid = 180;
  __u8 flag = PT_REGS_PARM2(ctx);
  bpf_printk("flag is %d\n", flag);
  if(!(flag & flag_delayed))
    return 0;

  struct op_k key;
  __builtin_memset(&key, 0, sizeof(key));
  ++varid;
  read_hprobe_varfield(ctx, varid++, &key.owner, sizeof(key.owner));
  if (read_hprobe_varfield(ctx, varid++, &key.tid, sizeof(key.tid)) != 0)
    return 0;

  key.pid = get_pid();

  struct op_v *vp = bpf_map_lookup_elem(&ops, &key);
  if (vp == NULL)
    return 0;

  __u64 str_addr = PT_REGS_PARM3(ctx);

  __u32 idx = vp->di.cnt;
  if (idx >= 5)
    return 0;

  bpf_probe_read_user_str(vp->di.delays[idx], 32, (void *)str_addr);
  vp->di.cnt++;
  return 0;
}

SEC("uprobe")
int uprobe_log_latency_fn(struct pt_regs *ctx)
{
  bpf_printk("Entered into log_latency_fn\n");
  int varid = 190;
  struct bluestore_lat_v bsl;
  __builtin_memset(&bsl, 0, sizeof(bsl));

  bpf_probe_read_user_str(bsl.name, sizeof(bsl.name), (void *)PT_REGS_PARM2(ctx));

  ++varid;
  if (read_hprobe_varfield(ctx, varid, &bsl.lat, sizeof(bsl.lat)) != 0)
    return 0;

  bsl.pid = get_pid();

  struct bluestore_lat_v *e = bpf_ringbuf_reserve(&rb, sizeof(struct bluestore_lat_v), 0);
  if (NULL == e) {
    count_rb_drop();
    return 0;
  }

  *e = bsl;
  bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);

  return 0;
}

// BlueStore::_txc_add_transaction
//
// A replica MOSDRepOp no longer contains the original ceph_osd_op vector.
// Its native lower-level operations are ObjectStore::Transaction::Op entries.
// queue_transactions invokes this function once per Transaction while the
// dequeue thread correlation is still present in ptid_opk.
SEC("uprobe")
int uprobe_txc_add_transaction(struct pt_regs *ctx)
{
  __u64 ptid = bpf_get_current_pid_tgid();
  struct op_k *key = bpf_map_lookup_elem(&ptid_opk, &ptid);
  if (key == NULL)
    return 0;

  struct op_v *vp = bpf_map_lookup_elem(&ops, key);
  if (vp == NULL || vp->op_type != MSG_OSD_REPOP)
    return 0;

  int varid = 200;
  __u64 txn_ops = 0;
  if (read_hprobe_varfield(ctx, varid++, &txn_ops, sizeof(txn_ops)) != 0)
    return 0;
  if (txn_ops == 0)
    return 0;
  vp->detail_ops_total += txn_ops;

  // op_bl reserves 32 packed Op entries per buffer. Capture only a
  // single-buffer list; otherwise report the total but do not mislabel data
  // from the append buffer as the beginning of the transaction.
  __u32 num_buffers = 0;
  if (read_hprobe_varfield(ctx, varid + 1, &num_buffers,
                           sizeof(num_buffers)) != 0)
    return 0;
  if (num_buffers != 1) {
    vp->detail_ops_captured = 0;
    vp->detail_ops_unavailable = 1;
    return 0;
  }
  if (vp->detail_ops_unavailable)
    return 0;

  __u64 carriage = 0;
  if (read_hprobe_varfield(ctx, varid, &carriage, sizeof(carriage)) != 0)
    return 0;
  if (carriage == 0)
    return 0;

  __u64 raw = 0;
  bpf_probe_read_user(&raw, sizeof(raw),
                      (void *)(carriage + OSDTRACE_BUFFER_PTR_RAW_OFFSET));
  if (raw == 0)
    return 0;

  __u32 buffer_offset = 0;
  bpf_probe_read_user(&buffer_offset, sizeof(buffer_offset),
                      (void *)(carriage + OSDTRACE_BUFFER_PTR_OFF_OFFSET));

  __u64 raw_data = 0;
  bpf_probe_read_user(&raw_data, sizeof(raw_data),
                      (void *)(raw + OSDTRACE_BUFFER_RAW_DATA_OFFSET));
  if (raw_data == 0)
    return 0;
  __u64 op_buffer = raw_data + buffer_offset;

#pragma unroll
  for (__u32 i = 0; i < MAX_DETAIL_OPS; ++i) {
    if (i >= txn_ops)
      break;
    __u32 captured = vp->detail_ops_captured;
    if (captured >= MAX_DETAIL_OPS)
      break;
    __u32 opcode = 0;
    bpf_probe_read_user(&opcode, sizeof(opcode),
                        (void *)(op_buffer + i * OBJECTSTORE_TXN_OP_SIZE));
    vp->detail_ops[captured & (MAX_DETAIL_OPS - 1)] = opcode;
    vp->detail_ops_captured = captured + 1;
  }

  return 0;
}

// Single-mode replica subop (MSG_OSD_REPOP) tracing.  Standalone like
// uprobe_log_op_stats_v2: no map state, latency computed in-kernel from the
// message's recv_stamp, subject to the same LATENCY_THRESHOLD_NS gate.
// repop_commit runs on the replica right before the MOSDRepOpReply is sent
// and only ever handles MSG_OSD_REPOP, so no message-type filter is needed.
//
// Varid layout for ReplicatedBackend::repop_commit (base 170), declaration
// order of its varpath list in osdtrace.cc:
//   +0 owner  +1 tid  +2 request data._len  +3 poid-name len  +4 poid-name ptr
//   +5 recv_stamp  +6 pg m_pool  +7 pg m_seed
// Varids 5..7 may be absent when tracing with DWARF JSON exported before they
// were added; +5 aborts the event (no latency without it), +6/+7 degrade to
// zeroed fields.
//
// This program must stay the last SEC("uprobe") in the file: func_progid
// indices in osdtrace.cc are positional in skeleton declaration order.
SEC("uprobe")
int uprobe_repop_commit_v2(struct pt_regs *ctx) {
  int base_varid = 170;
  __u64 recv_stamp = 0;
  if (read_hprobe_utime(ctx, base_varid + 5, &recv_stamp) != 0 || recv_stamp == 0)
    return 0;

  __u64 reply_stamp = bpf_ktime_get_boot_ns();

  if (LATENCY_THRESHOLD_NS > 0) {
    __u64 op_lat_ns = 0;
    if (recv_stamp > BOOTSTAMP_NS) {
      __u64 recv_boot_ns = recv_stamp - BOOTSTAMP_NS;
      if (reply_stamp > recv_boot_ns)
        op_lat_ns = reply_stamp - recv_boot_ns;
    }
    if (op_lat_ns < LATENCY_THRESHOLD_NS)
      return 0;
  }

  __u64 owner = 0;
  __u64 tid = 0;
  read_hprobe_varfield(ctx, base_varid, &owner, sizeof(owner));
  if (read_hprobe_varfield(ctx, base_varid + 1, &tid, sizeof(tid)) != 0)
    return 0;

  // bufferlist::_len is a 32-bit unsigned; read exactly 4 bytes.
  __u32 len = 0;
  if (read_hprobe_varfield(ctx, base_varid + 2, &len, sizeof(len)) != 0)
    return 0;

  struct op_v *op = bpf_ringbuf_reserve(&rb, sizeof(struct op_v), 0);
  if (op == NULL) {
    count_rb_drop();
    return 0;
  }
  *op = zero_op_v;

  op->owner = owner;
  op->tid = tid;
  op->pid = get_pid();
  op->reply_stamp = reply_stamp;
  op->recv_stamp = recv_stamp;
  op->op_type = MSG_OSD_REPOP;
  op->wb = len;

  read_hprobe_varfield_opt(ctx, base_varid + 6, &op->m_pool, sizeof(op->m_pool));
  read_hprobe_varfield_opt(ctx, base_varid + 7, &op->m_seed, sizeof(op->m_seed));

  __u64 name_len = 0;
  __u64 str_addr = 0;
  if (read_hprobe_varfield_opt(ctx, base_varid + 3, &name_len, sizeof(name_len)) == 0 &&
      read_hprobe_varfield_opt(ctx, base_varid + 4, &str_addr, sizeof(str_addr)) == 0 &&
      name_len > 0 && str_addr != 0) {
    __u32 nlen = name_len;
    if (nlen > OBJECT_NAME_LEN - 1)
      nlen = OBJECT_NAME_LEN - 1;
    bpf_probe_read_user(op->object_name, nlen & (OBJECT_NAME_LEN - 1),
                        (void *)str_addr);
  }

  bpf_ringbuf_submit(op, BPF_RB_NO_WAKEUP);
  return 0;
}
