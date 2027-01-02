#ifndef RADOSTRACE_COMMON_H
#define RADOSTRACE_COMMON_H

#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "bpf_ceph_types.h"
#include "utils.h"

inline const char *ceph_osd_op_str(int opc) {
  const char *op_str = nullptr;
#define GENERATE_CASE_ENTRY(op, opcode, str) \
  case CEPH_OSD_OP_##op:                     \
    op_str = str;                            \
    break;
  switch (opc) {
    __CEPH_FORALL_OSD_OPS(GENERATE_CASE_ENTRY)
  }
#undef GENERATE_CASE_ENTRY
  return op_str;
}

inline std::string format_rados_acting(const int acting[MAX_ACTING]) {
  std::ostringstream oss;
  oss << "[";
  bool first = true;
  for (int i = 0; i < MAX_ACTING; ++i) {
    if (acting[i] < 0) break;
    if (!first) oss << ",";
    oss << acting[i];
    first = false;
  }
  oss << "]";
  return oss.str();
}

inline std::string format_rados_ops(const struct client_op_v &op_v,
                                    bool *has_extent = nullptr,
                                    const char *sep = " ") {
  std::ostringstream oss;
  bool extent = false;
  oss << "[";
  __u32 shown =
      (op_v.ops_size < MAX_CLIENT_OPS) ? op_v.ops_size : MAX_CLIENT_OPS;
  for (__u32 i = 0; i < shown; ++i) {
    if (i) oss << sep;
    if (ceph_osd_op_extent(op_v.ops[i])) {
      const char *name = ceph_osd_op_str(op_v.ops[i]);
      oss << (name ? name : "unknown");
      extent = true;
    } else if (ceph_osd_op_call(op_v.ops[i])) {
      std::string cls(op_v.cls_ops[i].cls_name,
                      strnlen(op_v.cls_ops[i].cls_name,
                              sizeof(op_v.cls_ops[i].cls_name)));
      std::string meth(op_v.cls_ops[i].method_name,
                       strnlen(op_v.cls_ops[i].method_name,
                               sizeof(op_v.cls_ops[i].method_name)));
      oss << "call(" << cls << "." << meth << ")";
    } else {
      const char *name = ceph_osd_op_str(op_v.ops[i]);
      oss << (name ? name : "unknown");
    }
  }
  if (op_v.ops_size > shown) {
    if (shown) oss << sep;
    oss << "...+" << (op_v.ops_size - shown);
  }
  oss << "]";
  if (has_extent != nullptr) {
    *has_extent = extent;
  }
  return oss.str();
}

#endif  // RADOSTRACE_COMMON_H

#if defined(DWARF_PARSER_H) && !defined(RADOSTRACE_COMMON_DWARF_H)
#define RADOSTRACE_COMMON_DWARF_H

inline std::vector<std::string> radostrace_probe_units() {
  return {"Objecter.cc"};
}

inline DwarfParser::probes_t radostrace_build_probes() {
  return {
      {"Objecter::_send_op",
       {{"op", "tid"},
        {"this", "monc", "global_id"},
        {"op", "target", "osd"},
        {"op", "target", "base_oid", "name", "_M_string_length"},
        {"op", "target", "base_oid", "name", "_M_dataplus", "_M_p"},
        {"op", "target", "flags"},
        {"op", "target", "actual_pgid", "pgid", "m_pool"},
        {"op", "target", "actual_pgid", "pgid", "m_seed"},
        {"op", "target", "acting", "_M_impl", "_M_start"},
        {"op", "target", "acting", "_M_impl", "_M_finish"},
        {"op", "ops", "m_holder", "m_start"},
        {"op", "ops", "m_holder", "m_size"}}},
      {"Objecter::_finish_op",
       {{"op", "tid"},
        {"this", "monc", "global_id"},
        {"op", "target", "osd"}}},
  };
}

inline void radostrace_register_layout_requests(DwarfParser &dp) {
  dp.request_type_size("OSDOp");
  dp.request_member_offset("OSDOp", {"indata", "_carriage"});
  dp.request_member_offset("OSDOp", {"op", "extent", "offset"});
  dp.request_member_offset("OSDOp", {"op", "extent", "length"});
  dp.request_member_offset("OSDOp", {"op", "cls", "class_len"});
  dp.request_member_offset("OSDOp", {"op", "cls", "method_len"});
}

struct RadosRodataOffsets {
  __u32 osd_op_size = 0;
  __u32 extent_offset_off = 0;
  __u32 extent_length_off = 0;
  __u32 cls_class_off = 0;
  __u32 cls_method_off = 0;
  __u32 buffer_head_off = 0;
  __u32 buffer_raw_off = 8;
  __u32 buffer_off_off = 16;
  __u32 buffer_data_off = 32;

  __u32 send_op_reg = 0;
  __u32 send_this_reg = 0;
  __u32 fin_op_reg = 0;
  __u32 fin_this_reg = 0;

  __s64 off_tid = 0;
  __s64 off_monc = 0;
  __s64 off_global_id = 0;
  __s64 off_target_osd = 0;
  __s64 off_name_len = 0;
  __s64 off_name_ptr = 0;
  __s64 off_flags = 0;
  __s64 off_pool = 0;
  __s64 off_seed = 0;
  __s64 off_acting_start = 0;
  __s64 off_acting_finish = 0;
  __s64 off_ops_start = 0;
  __s64 off_ops_size = 0;
};

inline bool radostrace_extract_offsets(
    DwarfParser &dp,
    const std::vector<std::string> &lib_paths,
    RadosRodataOffsets &out,
    std::string *err_msg = nullptr) {
  auto set_err = [&](const std::string &msg) {
    if (err_msg != nullptr) *err_msg = msg;
  };

  bool layout_ok = true;
  auto need_size = [&](const char *type) -> __u32 {
    for (const auto &mod : lib_paths) {
      if (mod.empty()) continue;
      int v = dp.get_type_size(mod, type);
      if (v > 0) return static_cast<__u32>(v);
    }
    set_err(std::string("No size for ") + type + " in the DWARF data");
    layout_ok = false;
    return 0;
  };

  auto need_off = [&](const char *type,
                      const std::vector<std::string> &path) -> __u32 {
    for (const auto &mod : lib_paths) {
      if (mod.empty()) continue;
      int v = dp.get_member_offset(mod, type, path);
      if (v >= 0) return static_cast<__u32>(v);
    }
    set_err("No offset for " + DwarfParser::member_offset_key(type, path) +
            " in the DWARF data");
    layout_ok = false;
    return 0;
  };

  out.osd_op_size = need_size("OSDOp");
  __u32 carriage_off = need_off("OSDOp", {"indata", "_carriage"});
  if (layout_ok && carriage_off < 16) {
    set_err("Invalid OSDOp::indata._carriage offset: " +
            std::to_string(carriage_off));
    return false;
  }
  if (carriage_off >= 16) {
    out.buffer_head_off = carriage_off - 16;
  }
  out.extent_offset_off = need_off("OSDOp", {"op", "extent", "offset"});
  out.extent_length_off = need_off("OSDOp", {"op", "extent", "length"});
  out.cls_class_off = need_off("OSDOp", {"op", "cls", "class_len"});
  out.cls_method_off = need_off("OSDOp", {"op", "cls", "method_len"});
  out.buffer_raw_off = 8;
  out.buffer_off_off = 16;
  out.buffer_data_off = 32;
  if (!layout_ok) {
    return false;
  }

  const std::vector<VarField> *send_vfs = nullptr;
  const std::vector<VarField> *fin_vfs = nullptr;
  for (const auto &p : lib_paths) {
    if (p.empty()) continue;
    auto it_mod = dp.mod_func2vf.find(get_basename(p));
    if (it_mod == dp.mod_func2vf.end()) continue;
    auto &f2vf = it_mod->second;
    auto its = f2vf.find("Objecter::_send_op");
    auto itf = f2vf.find("Objecter::_finish_op");
    if (its != f2vf.end() && its->second.size() == 12 &&
        itf != f2vf.end() && itf->second.size() >= 2) {
      send_vfs = &its->second;
      fin_vfs = &itf->second;
      break;
    }
  }
  if (!send_vfs) {
    set_err("DWARF data lacks the Objecter::_send_op/_finish_op variables");
    return false;
  }

  auto flat_off = [](const VarField &vf, long long &off) -> bool {
    if (vf.varloc.stack) return false;
    off = 0;
    for (size_t i = 1; i < vf.fields.size(); ++i) {
      if (vf.fields[i].pointer && i >= 2) return false;
      off += vf.fields[i].offset;
    }
    return true;
  };

  long long off[12] = {};
  bool ok = true;
  for (int i = 0; i < 12; ++i) {
    if (i == 1) continue;
    ok = ok && flat_off((*send_vfs)[i], off[i]);
  }
  const VarField &gid = (*send_vfs)[1];
  ok = ok && !gid.varloc.stack && gid.fields.size() == 3 &&
       gid.fields[2].pointer;
  for (int i = 2; i < 12 && ok; ++i) {
    ok = ok && (*send_vfs)[i].varloc.reg == (*send_vfs)[0].varloc.reg;
  }
  long long fin_tid_off = -1;
  const VarField &fgid = (*fin_vfs)[1];
  ok = ok && flat_off((*fin_vfs)[0], fin_tid_off) && fin_tid_off == off[0];
  ok = ok && !fgid.varloc.stack && fgid.fields.size() == 3 &&
       fgid.fields[2].pointer && fgid.fields[1].offset == gid.fields[1].offset;
  if (!ok) {
    set_err("Objecter probe variable layout is not offset-collapsible");
    return false;
  }

  out.send_op_reg = (*send_vfs)[0].varloc.reg;
  out.send_this_reg = gid.varloc.reg;
  out.fin_op_reg = (*fin_vfs)[0].varloc.reg;
  out.fin_this_reg = fgid.varloc.reg;
  out.off_tid = off[0];
  out.off_monc = gid.fields[1].offset;
  out.off_global_id = gid.fields[2].offset;
  out.off_target_osd = off[2];
  out.off_name_len = off[3];
  out.off_name_ptr = off[4];
  out.off_flags = off[5];
  out.off_pool = off[6];
  out.off_seed = off[7];
  out.off_acting_start = off[8];
  out.off_acting_finish = off[9];
  out.off_ops_start = off[10];
  out.off_ops_size = off[11];
  return true;
}

template <typename Rodata>
inline void radostrace_apply_rodata(Rodata *rodata,
                                    const RadosRodataOffsets &off) {
  rodata->CEPH_OSD_OP_SIZE = off.osd_op_size;
  rodata->CEPH_OSD_OP_EXTENT_OFFSET_OFFSET = off.extent_offset_off;
  rodata->CEPH_OSD_OP_EXTENT_LENGTH_OFFSET = off.extent_length_off;
  rodata->CEPH_OSD_OP_CLS_CLASS_OFFSET = off.cls_class_off;
  rodata->CEPH_OSD_OP_CLS_METHOD_OFFSET = off.cls_method_off;
  rodata->CEPH_OSD_OP_BUFFER_HEAD_OFFSET = off.buffer_head_off;
  rodata->CEPH_OSD_OP_BUFFER_RAW_OFFSET = off.buffer_raw_off;
  rodata->CEPH_OSD_OP_BUFFER_OFF_OFFSET = off.buffer_off_off;
  rodata->CEPH_OSD_OP_BUFFER_DATA_OFFSET = off.buffer_data_off;
  rodata->SEND_OP_REG = off.send_op_reg;
  rodata->SEND_THIS_REG = off.send_this_reg;
  rodata->FIN_OP_REG = off.fin_op_reg;
  rodata->FIN_THIS_REG = off.fin_this_reg;
  rodata->OFF_TID = off.off_tid;
  rodata->OFF_MONC = off.off_monc;
  rodata->OFF_GLOBAL_ID = off.off_global_id;
  rodata->OFF_TARGET_OSD = off.off_target_osd;
  rodata->OFF_NAME_LEN = off.off_name_len;
  rodata->OFF_NAME_PTR = off.off_name_ptr;
  rodata->OFF_FLAGS = off.off_flags;
  rodata->OFF_POOL = off.off_pool;
  rodata->OFF_SEED = off.off_seed;
  rodata->OFF_ACTING_START = off.off_acting_start;
  rodata->OFF_ACTING_FINISH = off.off_acting_finish;
  rodata->OFF_OPS_START = off.off_ops_start;
  rodata->OFF_OPS_SIZE = off.off_ops_size;
}

#endif  // RADOSTRACE_COMMON_DWARF_H
