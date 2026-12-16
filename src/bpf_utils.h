#ifndef BPF_UTILS_H
#define BPF_UTILS_H

#include <stddef.h>

struct utime_t {
  __u32 sec;
  __u32 nsec;
};

static __always_inline __u64 to_nsec(struct utime_t *ut) {
  return (__u64)ut->sec * 1000000000ull + (__u64)ut->nsec;
}

static __always_inline __u32 get_pid() {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 pid = pid_tgid >> 32;
  return pid;
}

static __always_inline __u64 fetch_register(const struct pt_regs *const ctx, int reg) {
  __u64 v = 0;

#if defined(__TARGET_ARCH_x86)
  // x86_64 DWARF register numbers mapped to struct pt_regs byte offsets.
  // Read through bpf_probe_read_kernel so LLVM cannot sink direct ctx loads
  // into a modified ctx pointer dereference that the verifier rejects.
  static const __u8 x86_reg_off[16] = {
    [0]  = offsetof(struct pt_regs, rax),
    [1]  = offsetof(struct pt_regs, rdx),
    [2]  = offsetof(struct pt_regs, rcx),
    [3]  = offsetof(struct pt_regs, rbx),
    [4]  = offsetof(struct pt_regs, rsi),
    [5]  = offsetof(struct pt_regs, rdi),
    [6]  = offsetof(struct pt_regs, rbp),
    [7]  = offsetof(struct pt_regs, rsp),
    [8]  = offsetof(struct pt_regs, r8),
    [9]  = offsetof(struct pt_regs, r9),
    [10] = offsetof(struct pt_regs, r10),
    [11] = offsetof(struct pt_regs, r11),
    [12] = offsetof(struct pt_regs, r12),
    [13] = offsetof(struct pt_regs, r13),
    [14] = offsetof(struct pt_regs, r14),
    [15] = offsetof(struct pt_regs, r15),
  };
  if (reg >= 0 && reg < 16)
    bpf_probe_read_kernel(&v, sizeof(v), (const char *)ctx + x86_reg_off[reg]);
  else {
    bpf_printk("fetch_register: unexpected x86_64 register %d\n", reg);
  }

#elif defined(__TARGET_ARCH_arm64)
  // DWARF numbers x0-x30 as 0-30 and sp as 31, matching the layout of
  // struct user_pt_regs (reg * 8). Read through bpf_probe_read_kernel
  // because the verifier rejects variable-offset direct ctx accesses.
  if (reg >= 0 && reg <= 31)
    bpf_probe_read_kernel(&v, sizeof(v), (const char *)ctx + reg * 8);
  else {
    bpf_printk("fetch_register: unexpected ARM64 register %d\n", reg);
  }

#else
#error "Unsupported architecture: only x86 and arm64 are supported"
#endif

  return v;
}


// deal with member dereference vf->size > 1
static __noinline __attribute__((unused)) __u64 fetch_var_member_addr(__u64 cur_addr, struct VarField *vf) {
  if (vf == NULL) return 0;
  //__u64 cur_addr = fetch_register(ctx, vf->varloc.reg);
  if (cur_addr == 0) return 0;
  // special handling for the first member
  __u64 tmpaddr = 0;
  if (vf->varloc.stack) {
    cur_addr += vf->varloc.offset;
    if (vf->fields[1].pointer) {
      bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
      cur_addr = tmpaddr;
    }
  }
  cur_addr += vf->fields[1].offset;

  if (2 >= vf->size) return cur_addr;
  if (vf->fields[2].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[2].offset;
  } else {
    cur_addr += vf->fields[2].offset;
  }

  if (3 >= vf->size) return cur_addr;
  if (vf->fields[3].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[3].offset;
  } else {
    cur_addr += vf->fields[3].offset;
  }

  if (4 >= vf->size) return cur_addr;
  if (vf->fields[4].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[4].offset;
  } else {
    cur_addr += vf->fields[4].offset;
  }

  if (5 >= vf->size) return cur_addr;
  if (vf->fields[5].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[5].offset;
  } else {
    cur_addr += vf->fields[5].offset;
  }

  if (6 >= vf->size) return cur_addr;
  if (vf->fields[6].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[6].offset;
  } else {
    cur_addr += vf->fields[6].offset;
  }

  if (7 >= vf->size) return cur_addr;
  if (vf->fields[7].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[7].offset;
  } else {
    cur_addr += vf->fields[7].offset;
  }

  if (8 >= vf->size) return cur_addr;
  if (vf->fields[8].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[8].offset;
  } else {
    cur_addr += vf->fields[8].offset;
  }

  if (9 >= vf->size) return cur_addr;
  if (vf->fields[9].pointer) {
    bpf_probe_read_user(&tmpaddr, sizeof(tmpaddr), (void *)cur_addr);
    cur_addr = tmpaddr + vf->fields[9].offset;
  } else {
    cur_addr += vf->fields[9].offset;
  }

  return cur_addr;
}

#endif
