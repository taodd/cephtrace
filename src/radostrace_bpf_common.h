#ifndef RADOSTRACE_BPF_COMMON_H
#define RADOSTRACE_BPF_COMMON_H

/* Shared librados Objecter::_send_op / _finish_op BPF helpers used by both
 * radostrace.bpf.c and rgwtrace.bpf.c.
 *
 * Userspace populates these .rodata offsets before skeleton load via
 * radostrace_apply_rodata() from src/radostrace_common.h.
 */
const volatile __u32 CEPH_OSD_OP_SIZE = 0;
const volatile __u32 CEPH_OSD_OP_EXTENT_OFFSET_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_EXTENT_LENGTH_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_CLS_CLASS_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_CLS_METHOD_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_BUFFER_HEAD_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_BUFFER_RAW_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_BUFFER_OFF_OFFSET = 0;
const volatile __u32 CEPH_OSD_OP_BUFFER_DATA_OFFSET = 0;

const volatile __u32 SEND_OP_REG = 0;
const volatile __u32 SEND_THIS_REG = 0;
const volatile __u32 FIN_OP_REG = 0;
const volatile __u32 FIN_THIS_REG = 0;
const volatile __s64 OFF_TID = 0;
const volatile __s64 OFF_MONC = 0;        /* this + OFF_MONC -> MonClient* */
const volatile __s64 OFF_GLOBAL_ID = 0;   /* monc + OFF_GLOBAL_ID */
const volatile __s64 OFF_TARGET_OSD = 0;
const volatile __s64 OFF_NAME_LEN = 0;
const volatile __s64 OFF_NAME_PTR = 0;
const volatile __s64 OFF_FLAGS = 0;
const volatile __s64 OFF_POOL = 0;
const volatile __s64 OFF_SEED = 0;
const volatile __s64 OFF_ACTING_START = 0;
const volatile __s64 OFF_ACTING_FINISH = 0;
const volatile __s64 OFF_OPS_START = 0;
const volatile __s64 OFF_OPS_SIZE = 0;

#define RADOS_READ_OP(op_addr, dst, off) \
  bpf_probe_read_user(&(dst), sizeof(dst), (void *)((op_addr) + (off)))

static __always_inline __u64 radostrace_read_cid(struct pt_regs *ctx,
                                                 __u32 this_reg) {
  __u64 self = fetch_register(ctx, this_reg);
  __u64 monc = 0;
  __u64 cid = 0;
  if (self != 0)
    bpf_probe_read_user(&monc, sizeof(monc), (void *)(self + OFF_MONC));
  if (monc != 0)
    bpf_probe_read_user(&cid, sizeof(cid), (void *)(monc + OFF_GLOBAL_ID));
  return cid;
}

static __always_inline void radostrace_fill_target_and_acting(
    __u64 op, struct client_op_v *val) {
  RADOS_READ_OP(op, val->target_osd, OFF_TARGET_OSD);

  __u64 M_start = 0;
  __u64 m_finish = 0;
  RADOS_READ_OP(op, M_start, OFF_ACTING_START);
  RADOS_READ_OP(op, m_finish, OFF_ACTING_FINISH);

  for (int i = 0; i < MAX_ACTING; ++i) {
    val->acting[i] = -1;
    if (M_start < m_finish) {
      bpf_probe_read_user(&(val->acting[i]), sizeof(int), (void *)M_start);
      M_start += sizeof(int);
    } else {
      break;
    }
  }
}

static __always_inline void radostrace_fill_client_op(
    __u64 op, struct client_op_v *val) {
  radostrace_fill_target_and_acting(op, val);

  RADOS_READ_OP(op, val->rw, OFF_FLAGS);
  RADOS_READ_OP(op, val->m_pool, OFF_POOL);
  RADOS_READ_OP(op, val->m_seed, OFF_SEED);

  __u32 name_len = 0;
  __u64 name_base = 0;
  RADOS_READ_OP(op, name_len, OFF_NAME_LEN);
  RADOS_READ_OP(op, name_base, OFF_NAME_PTR);
  if (name_len > 127)
    name_len = 127;
  bpf_probe_read_user(val->object_name, name_len, (void *)name_base);

  __u64 m_start = 0;
  RADOS_READ_OP(op, m_start, OFF_OPS_START);
  RADOS_READ_OP(op, val->ops_size, OFF_OPS_SIZE);
  if (m_start == 0)
    val->ops_size = 0;

  val->offset = 0;
  val->length = 0;
  for (__u32 i = 0; i < MAX_CLIENT_OPS; ++i) {
    if (i < val->ops_size) {
      bpf_probe_read_user(&(val->ops[i]), sizeof(val->ops[i]), (void *)m_start);
      if (ceph_osd_op_extent(val->ops[i])) {
        bpf_probe_read_user(&val->offset, sizeof(val->offset),
                            (void *)(m_start + CEPH_OSD_OP_EXTENT_OFFSET_OFFSET));
        bpf_probe_read_user(&val->length, sizeof(val->length),
                            (void *)(m_start + CEPH_OSD_OP_EXTENT_LENGTH_OFFSET));
      } else if (ceph_osd_op_call(val->ops[i])) {
        __u8 cls_len = 0;
        __u8 method_len = 0;
        bpf_probe_read_user(&cls_len, sizeof(cls_len),
                            (void *)(m_start + CEPH_OSD_OP_CLS_CLASS_OFFSET));
        bpf_probe_read_user(&method_len, sizeof(method_len),
                            (void *)(m_start + CEPH_OSD_OP_CLS_METHOD_OFFSET));

        __u64 head_addr = m_start + CEPH_OSD_OP_BUFFER_HEAD_OFFSET;
        __u64 node = 0;
        bpf_probe_read_user(&node, sizeof(node), (void *)head_addr);
        if (node != head_addr) {
          __u64 raw = 0;
          __u32 off = 0;
          __u64 data = 0;
          bpf_probe_read_user(&raw, sizeof(raw),
                              (void *)(node + CEPH_OSD_OP_BUFFER_RAW_OFFSET));
          bpf_probe_read_user(&off, sizeof(off),
                              (void *)(node + CEPH_OSD_OP_BUFFER_OFF_OFFSET));
          bpf_probe_read_user(&data, sizeof(data),
                              (void *)(raw + CEPH_OSD_OP_BUFFER_DATA_OFFSET));

          __u64 str_start = data + off;
          __u8 cls_copy = cls_len;
          if (cls_copy > sizeof(val->cls_ops[i].cls_name) - 1)
            cls_copy = sizeof(val->cls_ops[i].cls_name) - 1;
          bpf_probe_read_user(val->cls_ops[i].cls_name, cls_copy,
                              (void *)str_start);

          __u8 method_copy = method_len;
          if (method_copy > sizeof(val->cls_ops[i].method_name) - 1)
            method_copy = sizeof(val->cls_ops[i].method_name) - 1;
          bpf_probe_read_user(val->cls_ops[i].method_name, method_copy,
                              (void *)(str_start + cls_len));
        }
      }
      m_start += CEPH_OSD_OP_SIZE;
    } else {
      break;
    }
  }

  val->sent_stamp = bpf_ktime_get_boot_ns();
  val->pid = get_pid();
}

#endif  // RADOSTRACE_BPF_COMMON_H
