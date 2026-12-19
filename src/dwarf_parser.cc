#include <errno.h>
#include <getopt.h>
#include <linux/types.h>
#include <stdio.h>
#include <sys/resource.h>
#include <time.h>

#include <cassert>
#include <cstring>
#include <ctime>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <queue>
#include <fstream>

extern "C" {
#include <dwarf.h>
#include <elf.h>
#include <gelf.h>
#include <elfutils/libdw.h>
#include <elfutils/libdwfl.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
}
#include "bpf_ceph_types.h"
#include "dwarf_parser.h"
#include "embedded_dwarf_data.h"
#include "utils.h"
#include "version_utils.h"

using namespace std;

bool DwarfParser::die_has_loclist(Dwarf_Die *begin_die) const {
  Dwarf_Die die;
  Dwarf_Attribute loc;

  if (dwarf_child(begin_die, &die) != 0) return false;

  do {
    switch (dwarf_tag(&die)) {
      case DW_TAG_formal_parameter:
      case DW_TAG_variable:
        if (dwarf_attr_integrate(&die, DW_AT_location, &loc)) {
          unsigned int form = dwarf_whatform(&loc);
          if (form == DW_FORM_sec_offset || form == DW_FORM_loclistx)
            return true;
        }
        break;
      default:
        if (dwarf_haschildren(&die))
          if (die_has_loclist(&die)) return true;
        break;
    }
  } while (dwarf_siblingof(&die, &die) == 0);

  return false;
}

bool DwarfParser::has_loclist() const {
  assert(cur_cu);
  return die_has_loclist(cur_cu);
}

bool DwarfParser::func_entrypc(Dwarf_Die *func, Dwarf_Addr *addr) {
  assert(func);

  *addr = 0;

  if (dwarf_entrypc(func, addr) == 0 && *addr != 0) return true;

  Dwarf_Addr base = 0, start = 0, end = 0;
  if (dwarf_ranges(func, 0, &base, &start, &end) > 0 && start != 0 &&
      dwarf_haspc(func, start) == 1) {
    *addr = start;
    return true;
  }

  return false;
}

Dwarf_Die *DwarfParser::resolve_typedecl(Dwarf_Die *type) {
  const char *name = dwarf_diename(type);
  if (!name) return NULL;

  string type_name = cache_type_prefix(type) + string(name);

  for (auto &p : global_type_cache) {
    auto &cus = p.second;
    for (auto i = cus.begin(); i != cus.end(); ++i) {
      auto &v = (*i).second;
      if (v.find(type_name) != v.end()) return &(v[type_name]);
    }
  }

  cerr << "Couldn't resolve type " << type_name << endl; 

  return NULL;
}

Dwarf_Die *DwarfParser::resolve_type_name(const std::string& name) {
  const std::string candidates[] = {
      name, "struct " + name, "union " + name, "enum " + name};

  for (auto &module : global_type_cache) {
    for (auto &cu : module.second) {
      for (const auto& candidate : candidates) {
        auto found = cu.second.find(candidate);
        if (found != cu.second.end()) {
          return &found->second;
        }
      }
    }
  }

  cerr << "Couldn't resolve type " << name << endl;
  return NULL;
}

void DwarfParser::request_type_size(const std::string& name) {
  requested_type_sizes.insert(name);
}

int DwarfParser::get_type_size(const std::string& module,
                               const std::string& name) const {
  auto module_it = mod_type_sizes.find(get_basename(module));
  if (module_it == mod_type_sizes.end())
    return -1;
  auto type_it = module_it->second.find(name);
  return type_it == module_it->second.end()
             ? -1
             : static_cast<int>(type_it->second);
}

// Strip typedef/cv wrappers in place so callers see the real aggregate.
// Uses dwarf_attr_die rather than dwarf_die_type: it reports failure instead
// of leaving the output DIE uninitialized, and follows DW_AT_signature into
// type units, where these types often live.
static void strip_type_wrappers(DwarfParser *dp, Dwarf_Die *die) {
  while (dwarf_tag(die) == DW_TAG_typedef ||
         dwarf_tag(die) == DW_TAG_const_type ||
         dwarf_tag(die) == DW_TAG_volatile_type ||
         dwarf_tag(die) == DW_TAG_restrict_type) {
    Dwarf_Die referent;
    if (dp->dwarf_attr_die(die, DW_AT_type, &referent) == nullptr)
      return;
    *die = referent;
  }
}

bool DwarfParser::find_cached_type(Dwfl_Module *module, const std::string& name,
                                   Dwarf_Die &out) {
  auto module_it = global_type_cache.find(module);
  if (module_it == global_type_cache.end())
    return false;

  const std::string candidates[] = {
      name, "struct " + name, "union " + name, "enum " + name};
  Dwarf_Die *type = nullptr;
  for (auto& cu : module_it->second) {
    for (const auto& candidate : candidates) {
      auto found = cu.second.find(candidate);
      if (found != cu.second.end()) {
        type = &found->second;
        break;
      }
    }
    if (type != nullptr)
      break;
  }
  if (type == nullptr)
    return false;

  out = *type;
  strip_type_wrappers(this, &out);
  return true;
}

int DwarfParser::resolve_type_size(Dwfl_Module *module,
                                   const std::string& name) {
  Dwarf_Die current;
  if (!find_cached_type(module, name, current))
    return -1;

  Dwarf_Word size = 0;
  if (dwarf_aggregate_size(&current, &size) != 0 ||
      size > std::numeric_limits<uint32_t>::max())
    return -1;
  return static_cast<int>(size);
}

// Byte offset of a DW_TAG_member or DW_TAG_inheritance DIE within its
// containing type.
//
// DWARF permits DW_AT_data_member_location to be omitted when the member
// starts at the beginning of the containing entity, so a missing attribute
// means offset 0 -- not an error.  That case is the rule, not the exception,
// for union members (every member of ceph_osd_op's anonymous union) and for
// the first member of a struct (OSDOp::op).  Bitfields, which carry
// DW_AT_data_bit_offset instead, have no whole-byte offset and do fail.
static bool member_byte_offset(Dwarf_Die *die, Dwarf_Word &off) {
  off = 0;
  if (dwarf_hasattr_integrate(die, DW_AT_data_bit_offset))
    return false;
  if (!dwarf_hasattr_integrate(die, DW_AT_data_member_location))
    return true;
  Dwarf_Attribute attr;
  if (dwarf_attr_integrate(die, DW_AT_data_member_location, &attr) == nullptr)
    return false;
  // Constant form covers every case we care about; a location-expression form
  // (older producers, virtual bases) fails here and surfaces as "not found"
  // rather than a wrong offset.
  return dwarf_formudata(&attr, &off) == 0;
}

// Find `member` directly in `parent`, in one of its base classes, or inside an
// anonymous struct/union member, and report its offset relative to the start of
// `parent`.
//
// Breadth-first, accumulating an offset along two kinds of transparent edge:
//   - DW_TAG_inheritance: without adding the base's offset within its derived
//     type, an inherited member would be reported at its offset within the
//     base, which is only correct when the base sits at offset 0.
//   - unnamed DW_TAG_member: C/C++ anonymous unions and structs, whose members
//     are named directly on the enclosing type.  ceph_osd_op needs this --
//     `extent` and `cls` are members of its anonymous union, not of the struct.
static bool find_member_offset_in(DwarfParser *dp, Dwarf_Die parent,
                                  const std::string& member,
                                  Dwarf_Word &offset_out,
                                  Dwarf_Die &member_type_out) {
  // (type DIE, offset of that type within the original parent)
  std::queue<std::pair<Dwarf_Die, Dwarf_Word>> base_q;
  base_q.push({parent, 0});

  while (!base_q.empty()) {
    // Search the current class and its nested anonymous aggregates before
    // falling back to base classes, matching C++ member-hiding rules.
    std::queue<std::pair<Dwarf_Die, Dwarf_Word>> scope_q;
    scope_q.push(base_q.front());
    base_q.pop();

    while (!scope_q.empty()) {
      Dwarf_Die cur = scope_q.front().first;
      Dwarf_Word base_off = scope_q.front().second;
      scope_q.pop();

      Dwarf_Die child;
      if (dwarf_child(&cur, &child) != 0)
        continue;
      do {
        int tag = dwarf_tag(&child);
        if (tag == DW_TAG_inheritance) {
          Dwarf_Word inh_off = 0;
          if (!member_byte_offset(&child, inh_off))
            continue;
          Dwarf_Die base;
          if (dp->dwarf_attr_die(&child, DW_AT_type, &base) == nullptr)
            continue;
          strip_type_wrappers(dp, &base);
          base_q.push({base, base_off + inh_off});
          continue;
        }
        if (tag != DW_TAG_member)
          continue;
        const char *name = dwarf_diename(&child);
        if (name == nullptr) {
          // Anonymous struct/union: its members belong to the enclosing scope.
          Dwarf_Word anon_off = 0;
          if (!member_byte_offset(&child, anon_off))
            continue;
          Dwarf_Die anon;
          if (dp->dwarf_attr_die(&child, DW_AT_type, &anon) == nullptr)
            continue;
          strip_type_wrappers(dp, &anon);
          int anon_tag = dwarf_tag(&anon);
          if (anon_tag == DW_TAG_structure_type || anon_tag == DW_TAG_union_type ||
              anon_tag == DW_TAG_class_type)
            scope_q.push({anon, base_off + anon_off});
          continue;
        }
        if (member != name)
          continue;
        Dwarf_Word off = 0;
        if (!member_byte_offset(&child, off))
          return false;  // bitfield: no byte offset to report
        offset_out = base_off + off;
        if (dp->dwarf_attr_die(&child, DW_AT_type, &member_type_out) == nullptr)
          return false;
        strip_type_wrappers(dp, &member_type_out);
        return true;
      } while (dwarf_siblingof(&child, &child) == 0);
    }
  }
  return false;
}

int DwarfParser::resolve_member_offset(Dwfl_Module *module,
                                       const std::string& type_name,
                                       const std::vector<std::string>& path) {
  if (path.empty())
    return -1;

  Dwarf_Die current;
  if (!find_cached_type(module, type_name, current))
    return -1;

  Dwarf_Word total = 0;
  for (const auto& member : path) {
    Dwarf_Word off = 0;
    Dwarf_Die member_type;
    if (!find_member_offset_in(this, current, member, off, member_type))
      return -1;
    total += off;
    current = member_type;
  }
  if (total > std::numeric_limits<uint32_t>::max())
    return -1;
  return static_cast<int>(total);
}

std::string DwarfParser::member_offset_key(
    const std::string& type, const std::vector<std::string>& path) {
  std::string key = type + "::";
  for (size_t i = 0; i < path.size(); ++i) {
    if (i)
      key += ".";
    key += path[i];
  }
  return key;
}

void DwarfParser::request_member_offset(const std::string& type,
                                        const std::vector<std::string>& path) {
  requested_member_offsets.insert({type, path});
}

int DwarfParser::get_member_offset(const std::string& module,
                                   const std::string& type,
                                   const std::vector<std::string>& path) const {
  auto module_it = mod_member_offsets.find(get_basename(module));
  if (module_it == mod_member_offsets.end())
    return -1;
  auto off_it = module_it->second.find(member_offset_key(type, path));
  return off_it == module_it->second.end()
             ? -1
             : static_cast<int>(off_it->second);
}

const char *DwarfParser::cache_type_prefix(Dwarf_Die *type) {
  switch (dwarf_tag(type)) {
    case DW_TAG_enumeration_type:
      return "enum ";
    case DW_TAG_structure_type:
    case DW_TAG_class_type:
      // treating struct/class as equals
      return "struct ";
    case DW_TAG_union_type:
      return "union ";
  }
  return "";
}

int DwarfParser::iterate_types_in_cu(mod_cu_type_cache_t & mcu, Dwarf_Die *cu_die) {
  assert(cu_die);
  assert(dwarf_tag(cu_die) == DW_TAG_compile_unit ||
         dwarf_tag(cu_die) == DW_TAG_type_unit ||
         dwarf_tag(cu_die) == DW_TAG_partial_unit);

  if (dwarf_tag(cu_die) == DW_TAG_partial_unit) return DWARF_CB_OK;

  cu_type_cache_t &v = mcu[cu_die->addr];
  // TODO inner types process
  // bool has_inner_types = dwarf_srclang(cu_die) == DW_LANG_C_plus_plus;

  int rc = DWARF_CB_OK;
  Dwarf_Die die;

  if (dwarf_child(cu_die, &die) != 0) return rc;

  do
    /* We're only currently looking for named types,
     * although other types of declarations exist */
    switch (dwarf_tag(&die)) {
      case DW_TAG_base_type:
      case DW_TAG_enumeration_type:
      case DW_TAG_structure_type:
      case DW_TAG_class_type:
      case DW_TAG_typedef:
      case DW_TAG_union_type: {
        const char *name = dwarf_diename(&die);
        if (!name || dwarf_hasattr(&die, DW_AT_declaration)
            /*TODO || has_only_decl_members(die)*/)
          continue;
        string type_name = cache_type_prefix(&die) + string(name);
        if (v.find(type_name) == v.end()) v[type_name] = die;

      }

      break;

      case DW_TAG_namespace:
        break;
      case DW_TAG_imported_unit:
        break;
    }
  while (rc == DWARF_CB_OK && dwarf_siblingof(&die, &die) == 0);

  return rc;
}

void DwarfParser::traverse_module(Dwfl_Module *mod, Dwarf *dw, bool want_type) {
  assert(dw && mod);

  Dwarf_Off off = 0;
  size_t cuhl;
  Dwarf_Off noff;

  mod_cu_type_cache_t &mcu = global_type_cache[mod];
  while (dwarf_nextcu(dw, off, &noff, &cuhl, NULL, NULL, NULL) == 0) {
    Dwarf_Die die_mem;
    Dwarf_Die *die;
    die = dwarf_offdie(dw, off + cuhl, &die_mem);
    string cu_name = dwarf_diename(die) ?: "<unknown>";
    //cout << "preprocess_module cu name " << cu_name << endl;
    /* Skip partial units. */
    if (dwarf_tag(die) == DW_TAG_compile_unit) {
      iterate_types_in_cu(mcu, die);
    }
    off = noff;
  }

  if (want_type) {
    // Process type units.
    Dwarf_Off off = 0;
    size_t cuhl;
    Dwarf_Off noff;
    uint64_t type_signature;
    while (dwarf_next_unit(dw, off, &noff, &cuhl, NULL, NULL, NULL, NULL,
                           &type_signature, NULL) == 0) {
      Dwarf_Die die_mem;
      Dwarf_Die *die;
      die = dwarf_offdie_types(dw, off + cuhl, &die_mem);
      if (dwarf_tag(die) == DW_TAG_type_unit) iterate_types_in_cu(mcu, die);
      off = noff;
    }
  }
}

bool DwarfParser::find_param(Dwarf_Die *func, string symbol,
                             Dwarf_Die &vardie) {
  // dwarf_getscopevar: returns a non-negative scope index on success, -1 on
  // error or -2 when no matching variable exists.  On failure it leaves
  // vardie untouched, so the caller must not use it.
  return dwarf_getscopevar(func, 1, symbol.c_str(), 0, NULL, 0, 0, &vardie) >= 0;
}

Dwarf_Attribute *DwarfParser::find_func_frame_base(
    Dwarf_Die *func, Dwarf_Attribute *fb_attr_mem) {
  assert(dwarf_tag(func) == DW_TAG_subprogram);

  Dwarf_Attribute *fb_attr = NULL;
  fb_attr = dwarf_attr_integrate(func, DW_AT_frame_base, fb_attr_mem);
  return fb_attr;
}

// --- SysV-AMD64 incoming-argument classification ---------------------------
//
// Used only as a fallback when a parameter's DW_AT_location is missing.  We
// reconstruct where the argument lives at function entry from the calling
// convention.  Only the INTEGER and (stack) MEMORY classes are handled — the
// classes osdtrace's traced parameters actually use (pointers, references,
// integers/enums, and large by-value aggregates such as osd_reqid_t).  Any
// parameter we cannot classify with confidence makes the whole fallback bail,
// so we never emit a guessed-wrong location.
namespace {
enum AbiClass { ABI_INTEGER, ABI_MEMORY, ABI_UNHANDLED };

// Peel typedef/const/volatile/restrict down to the underlying type DIE.
bool peel_type(Dwarf_Die *t) {
  for (;;) {
    switch (dwarf_tag(t)) {
      case DW_TAG_typedef:
      case DW_TAG_const_type:
      case DW_TAG_volatile_type:
      case DW_TAG_restrict_type: {
        Dwarf_Attribute a;
        if (dwarf_attr_integrate(t, DW_AT_type, &a) == NULL) return false;
        if (dwarf_formref_die(&a, t) == NULL) return false;
        break;
      }
      default:
        return true;
    }
  }
}

// Classify a parameter by its type DIE.  Returns false if the type cannot be
// resolved (caller treats that as ABI_UNHANDLED / bail).
AbiClass classify_param(Dwarf_Die *param, Dwarf_Word &size) {
  Dwarf_Attribute ta;
  Dwarf_Die t;
  if (dwarf_attr_integrate(param, DW_AT_type, &ta) == NULL) return ABI_UNHANDLED;
  if (dwarf_formref_die(&ta, &t) == NULL) return ABI_UNHANDLED;
  if (!peel_type(&t)) return ABI_UNHANDLED;

  switch (dwarf_tag(&t)) {
    case DW_TAG_pointer_type:
    case DW_TAG_reference_type:
    case DW_TAG_rvalue_reference_type:
    case DW_TAG_enumeration_type:
      size = 8;
      return ABI_INTEGER;

    case DW_TAG_base_type: {
      Dwarf_Attribute ea;
      Dwarf_Word enc = 0;
      if (dwarf_attr_integrate(&t, DW_AT_encoding, &ea) != NULL)
        dwarf_formudata(&ea, &enc);
      // Floats go in SSE registers — not handled here.
      if (enc == DW_ATE_float || enc == DW_ATE_complex_float) return ABI_UNHANDLED;
      Dwarf_Word sz = 0;
      if (dwarf_aggregate_size(&t, &sz) != 0 || sz > 8) return ABI_UNHANDLED;
      size = sz;
      return ABI_INTEGER;
    }

    case DW_TAG_structure_type:
    case DW_TAG_class_type:
    case DW_TAG_union_type:
    case DW_TAG_array_type: {
      Dwarf_Word sz = 0;
      if (dwarf_aggregate_size(&t, &sz) != 0) return ABI_UNHANDLED;
      // Aggregates > 16 bytes are MEMORY class (passed on the stack).  Smaller
      // ones need eightbyte field classification (INTEGER/SSE) — bail.
      if (sz > 16) {
        size = sz;
        return ABI_MEMORY;
      }
      return ABI_UNHANDLED;
    }

    default:
      return ABI_UNHANDLED;
  }
}
}  // namespace

bool DwarfParser::abi_stack_location(Dwarf_Die *func, Dwarf_Addr pc,
                                     long cfa_off, VarLocation &varloc) {
  // Resolve the call-frame CFA at pc into a (reg, offset) pair, then add the
  // argument's CFA-relative offset.  Identical machinery to DW_OP_fbreg.
  Dwarf_Attribute fb_mem;
  Dwarf_Attribute *fb = find_func_frame_base(func, &fb_mem);
  if (fb == NULL) {
    cerr << "abi_stack_location: function has no frame base" << endl;
    return false;
  }
  Dwarf_Op *fb_expr = nullptr;
  size_t fb_len = 0;
  if (dwarf_getlocation_addr(fb, pc, &fb_expr, &fb_len, 1) != 1 ||
      fb_expr == nullptr || fb_len == 0) {
    cerr << "abi_stack_location: frame base expr failed" << endl;
    return false;
  }
  varloc = {};
  if (!translate_expr(nullptr, fb_expr, fb_len, pc, varloc)) return false;
  varloc.offset += static_cast<int>(cfa_off);
  varloc.stack = true;
  return true;
}

bool DwarfParser::abi_param_location(Dwarf_Die *func, Dwarf_Die &target,
                                     Dwarf_Addr pc, VarLocation &varloc) {
#if !defined(__x86_64__)
  // Everything below encodes the SysV-AMD64 calling convention (INTEGER
  // register order, MEMORY-class stack layout); on any other architecture
  // those register numbers and offsets would be wrong (e.g. DWARF regnum 5
  // is RDI on x86-64 but x5 on arm64).  osdtrace/radostrace always run
  // natively on the host they trace, so a non-x86-64 build can never face an
  // x86-64 target: decline the recovery and let the caller fail gracefully.
  (void)func; (void)target; (void)pc; (void)varloc;
  return false;
#else
  // SysV-AMD64 INTEGER argument registers, in order, as DWARF register
  // numbers: RDI=5, RSI=4, RDX=1, RCX=2, R8=8, R9=9.
  static const int kIntArgRegs[6] = {5, 4, 1, 2, 8, 9};
  int int_regs_used = 0;
  long stack_off = 0;  // CFA-relative offset of the next stack argument
  Dwarf_Off target_off = dwarf_dieoffset(&target);

  Dwarf_Die child;
  if (dwarf_child(func, &child) != 0) {
    cerr << "abi_param_location: function has no children" << endl;
    return false;
  }
  do {
    if (dwarf_tag(&child) != DW_TAG_formal_parameter) continue;

    Dwarf_Word size = 0;
    AbiClass cls = classify_param(&child, size);
    if (cls == ABI_UNHANDLED) {
      cerr << "abi_param_location: unhandled parameter class; cannot recover "
              "location" << endl;
      return false;  // safety net: never guess
    }

    bool is_target = (dwarf_dieoffset(&child) == target_off);

    if (cls == ABI_INTEGER) {
      if (int_regs_used < 6) {
        if (is_target) {
          varloc.reg = kIntArgRegs[int_regs_used];
          varloc.offset = 0;
          varloc.stack = false;
          return true;
        }
        ++int_regs_used;
      } else {  // overflowed to the stack, one eightbyte
        if (is_target) return abi_stack_location(func, pc, stack_off, varloc);
        stack_off += 8;
      }
    } else {  // ABI_MEMORY: always on the stack, size rounded up to 8 bytes
      if (is_target) return abi_stack_location(func, pc, stack_off, varloc);
      stack_off += (long)((size + 7) & ~(Dwarf_Word)7);
    }
  } while (dwarf_siblingof(&child, &child) == 0);

  cerr << "abi_param_location: target parameter not found among formals" << endl;
  return false;
#endif  // __x86_64__
}

bool DwarfParser::translate_param_location(Dwarf_Die *func, string symbol,
                                           Dwarf_Addr pc, Dwarf_Die &vardie,
                                           VarLocation &varloc) {
  if (!find_param(func, symbol, vardie)) {
    cerr << "Couldn't find parameter " << symbol << endl;
    return false;
  }

  Dwarf_Attribute loc_attr;
  if (dwarf_attr_integrate(&vardie, DW_AT_location, &loc_attr) == NULL) {
    // The compiler emitted no location for this parameter.  This happens for
    // forwarded by-value aggregates under -march=x86-64-v3 (e.g. reqid in
    // ReplicatedBackend::submit_transaction on Ubuntu amd64v3 / CentOS el10):
    // the value is still at its ABI incoming-argument slot, so recover it from
    // the SysV-AMD64 calling convention instead of giving up.
    if (abi_param_location(func, vardie, pc, varloc)) {
      cerr << "Recovered ABI incoming location for parameter " << symbol << endl;
      return true;
    }
    cerr << "Parameter " << symbol << " has no DW_AT_location" << endl;
    return false;
  }

  Dwarf_Op *expr = nullptr;
  size_t len = 0;
  int r = dwarf_getlocation_addr(&loc_attr, pc, &expr, &len, 1);
  if (r != 1 || expr == nullptr || len == 0) {
    cerr << "Get param location expr failed for symbol " << symbol << endl;
    return false;
  }

  Dwarf_Attribute fb_attr_mem;
  Dwarf_Attribute *fb_attr = find_func_frame_base(func, &fb_attr_mem);
  varloc = {};
  return translate_expr(fb_attr, expr, len, pc, varloc);
}

bool DwarfParser::find_prologue(Dwarf_Die *func, Dwarf_Addr &pc) {
  Dwarf_Addr entrypc;
  const char *raw_name = dwarf_diename(func);
  string funcname = raw_name ? raw_name : "<unknown>";
  if (func_entrypc(func, &entrypc) == false) {
    cerr << "Empty in func_entrypc " << funcname << endl;
    return false;
  }

  int dwbias = 0;
  entrypc += dwbias;

  // identify whether it's compiled with -O2 -g
  if (has_loclist()) {
    pc = entrypc;
    return true;
  }

  Dwarf_Addr *bkpts = NULL;
  int bcnt = dwarf_entry_breakpoints(func, &bkpts);
  if (bcnt <= 0) {
    cerr << "Couldn't found prologue for function " << funcname << endl;
    return false;
  }

  if (bcnt > 1) {
    cout << "Found more than 1 prologue for function " << funcname << endl;
  }
  pc = bkpts[0];
  free(bkpts);
  cout << "prologue is " << pc << endl;
  return true;
}

bool DwarfParser::vaddr_to_file_offset(Dwarf_Addr pc, Dwarf_Addr &offset) const {
  assert(cur_mod != nullptr);
  GElf_Addr elf_bias = 0;
  Elf *elf = dwfl_module_getelf(cur_mod, &elf_bias);
  if (!elf) {
    cerr << "dwfl_module_getelf failed for " << cur_mod_name << endl;
    return false;
  }

  size_t phnum = 0;
  if (elf_getphdrnum(elf, &phnum) != 0) {
    cerr << "elf_getphdrnum failed for " << cur_mod_name << endl;
    return false;
  }

  Dwarf_Addr vaddr = pc + cur_mod_bias - elf_bias;
  for (size_t i = 0; i < phnum; ++i) {
    GElf_Phdr phdr;
    if (!gelf_getphdr(elf, i, &phdr)) {
      continue;
    }
    if (phdr.p_type == PT_LOAD && (phdr.p_flags & PF_X) &&
        vaddr >= phdr.p_vaddr && vaddr < phdr.p_vaddr + phdr.p_filesz) {
      offset = vaddr - phdr.p_vaddr + phdr.p_offset;
      return true;
    }
  }

  cerr << "failed to map virtual address 0x" << hex << vaddr << dec
       << " to ELF file offset in " << cur_mod_name << endl;
  return false;
}

bool DwarfParser::dwarf_die_type(Dwarf_Die *die, Dwarf_Die *typedie_mem) const {
  Dwarf_Attribute attr_mem, *attr;
  attr = dwarf_attr_integrate(die, DW_AT_type, &attr_mem);
  Dwarf_Die *tmpdie = dwarf_formref_die(attr, typedie_mem);
  if (tmpdie != NULL && dwarf_tag(tmpdie) == DW_TAG_unspecified_type) {
    cout << "detects unspecified type" << endl;
    return false;
  } else if (tmpdie == NULL) {
    cerr << "no type detected" << endl;
    return false;
  }
  return true;
}

Dwarf_Die * DwarfParser::dwarf_attr_die(Dwarf_Die *die, unsigned int attr_flag, Dwarf_Die *result)
{
  Dwarf_Attribute attr_mem, *attr;
  attr = dwarf_attr_integrate(die, attr_flag, &attr_mem);
  if (dwarf_formref_die (attr, result) != NULL)
    {
      /* Get the actual DIE type*/
      if (attr_flag == DW_AT_type)
        {
          Dwarf_Attribute sigm;
          Dwarf_Attribute *sig = dwarf_attr (result, DW_AT_signature, &sigm);
          if (sig != NULL)
            result = dwarf_formref_die (sig, result);

          /* A DW_AT_signature might point to a type_unit, then
             the actual type DIE we want is the first child.  */
          if (result != NULL && dwarf_tag (result) == DW_TAG_type_unit)
            dwarf_child (result, result);
        }
      return result;
    }
  return NULL;
}

bool DwarfParser::find_class_member(Dwarf_Die *vardie, Dwarf_Die *typedie,
                                    const string &member, int &offset) {
  auto eval_member_location = [&](Dwarf_Die *d, int &out_off) -> bool {
    Dwarf_Attribute attr;
    if (dwarf_attr_integrate(d, DW_AT_data_member_location, &attr) == nullptr) {
      return false;
    }
    Dwarf_Op *expr = nullptr;
    size_t len = 0;
    VarLocation varloc{};
    if (dwarf_getlocation(&attr, &expr, &len) != 0 ||
        expr == nullptr || len == 0 ||
        !translate_expr(nullptr, expr, len, 0, varloc)) {
      return false;
    }
    out_off = varloc.offset;
    return true;
  };

  std::queue<std::pair<Dwarf_Die, int>> base_queue;
  std::unordered_set<const void *> visited;
  base_queue.push({*typedie, 0});

  while (!base_queue.empty()) {
    // Resolve the current class's direct members and its full nested anonymous
    // struct/union closure before searching inherited base classes, matching
    // C++ name-lookup hiding rules.
    std::queue<std::pair<Dwarf_Die, int>> scope_queue;
    scope_queue.push(base_queue.front());
    base_queue.pop();

    while (!scope_queue.empty()) {
      auto [cur_die, base_off] = scope_queue.front();
      scope_queue.pop();

      if (dwarf_peel_type(&cur_die, &cur_die) != 0) {
        continue;
      }

      if (dwarf_hasattr(&cur_die, DW_AT_declaration)) {
        Dwarf_Die *resolved = resolve_typedecl(&cur_die);
        if (resolved == nullptr) {
          continue;
        }
        cur_die = *resolved;
      }
      int cur_tag = dwarf_tag(&cur_die);

      if (!visited.insert(cur_die.addr).second) {
        continue;
      }

      Dwarf_Die die;
      if (dwarf_child(&cur_die, &die) != 0) {
        // Empty class/base has no child DIEs; continue searching remaining scopes.
        continue;
      }

      do {
        int tag = dwarf_tag(&die);
        if (tag == DW_TAG_inheritance) {
          Dwarf_Die inheritee;
          if (!dwarf_attr_die(&die, DW_AT_type, &inheritee)) {
            continue;
          }
          int inh_off = 0;
          if (dwarf_hasattr_integrate(&die, DW_AT_data_member_location)) {
            if (!eval_member_location(&die, inh_off)) {
              continue;
            }
          } else if (dwarf_hasattr_integrate(&die, DW_AT_virtuality)) {
            continue;
          }
          base_queue.push({inheritee, base_off + inh_off});
        } else if (tag == DW_TAG_member) {
          const char *name = dwarf_diename(&die);
          if (name == nullptr) {
            // Anonymous struct or union member: search in the current scope
            // before falling back to base classes.
            int anon_off = 0;
            if (dwarf_hasattr_integrate(&die, DW_AT_data_member_location)) {
              if (!eval_member_location(&die, anon_off)) {
                continue;
              }
            }
            Dwarf_Die anon;
            if (!dwarf_attr_die(&die, DW_AT_type, &anon)) {
              continue;
            }
            if (dwarf_peel_type(&anon, &anon) != 0) {
              continue;
            }
            int anon_tag = dwarf_tag(&anon);
            if (anon_tag == DW_TAG_structure_type ||
                anon_tag == DW_TAG_union_type ||
                anon_tag == DW_TAG_class_type) {
              scope_queue.push({anon, base_off + anon_off});
            }
            continue;
          }
          if (name != member) {
            continue;
          }
          *vardie = die;
          if (dwarf_hasattr_integrate(vardie, DW_AT_data_bit_offset) ||
              dwarf_hasattr_integrate(vardie, DW_AT_bit_size)) {
            cerr << "Error: unsupported bitfield member " << member << endl;
            return false;
          }
          if (dwarf_hasattr_integrate(vardie, DW_AT_data_member_location)) {
            int mem_off = 0;
            if (!eval_member_location(vardie, mem_off)) {
              cerr << "Error: failed to get location of attr for field " << member << endl;
              return false;
            }
            offset = base_off + mem_off;
            return true;
          } else if (cur_tag == DW_TAG_union_type &&
                     !dwarf_hasattr(vardie, DW_AT_declaration)) {
            offset = base_off;
            return true;
          }
          return false;
        }
      } while (dwarf_siblingof(&die, &die) == 0);
    }
  }

  cerr << "couldn't find member " << member << endl;
  return false;
}

bool DwarfParser::translate_fields(Dwarf_Die *vardie, Dwarf_Die *typedie,
                                   const vector<string> &fields,
                                   vector<Field> &res) {
  int i = 1;
  Field field = {0, false};
  res.clear();
  res.push_back({0, false});
  while (i < (int)fields.size()) {
    // A cast token changes only the DWARF type used to resolve subsequent
    // members. The following real field retains the pointer dereference.
    static const std::string cast_prefix = "cast:";
    if (fields[i].compare(0, cast_prefix.size(), cast_prefix) == 0) {
      while (dwarf_tag(typedie) == DW_TAG_typedef ||
             dwarf_tag(typedie) == DW_TAG_const_type ||
             dwarf_tag(typedie) == DW_TAG_volatile_type ||
             dwarf_tag(typedie) == DW_TAG_restrict_type) {
        if (!dwarf_die_type(typedie, typedie)) {
          cerr << "Error: failed to resolve underlying type for cast " << fields[i] << endl;
          return false;
        }
      }
      if (dwarf_tag(typedie) != DW_TAG_pointer_type &&
          dwarf_tag(typedie) != DW_TAG_reference_type &&
          dwarf_tag(typedie) != DW_TAG_rvalue_reference_type) {
        clog << "invalid cast from non-pointer type at " << fields[i] << endl;
        return false;
      }

      Dwarf_Die *cast_type =
          resolve_type_name(fields[i].substr(cast_prefix.size()));
      if (cast_type == NULL) {
        return false;
      }
      *typedie = *cast_type;
      field.pointer = true;
      ++i;
      continue;
    }

    switch (dwarf_tag(typedie)) {
      case DW_TAG_typedef:
      case DW_TAG_const_type:
      case DW_TAG_volatile_type:
      case DW_TAG_restrict_type:
        /* Just iterate on the referent type.  */
        if (!dwarf_die_type(typedie, typedie)) {
          cerr << "Error: failed to resolve underlying type for field " << fields[i] << endl;
          return false;
        }
        break;

      case DW_TAG_reference_type:
      case DW_TAG_rvalue_reference_type:
        field.pointer = true;
        if (!dwarf_die_type(typedie, typedie)) {
          cerr << "Error: failed to resolve referent type for field " << fields[i] << endl;
          return false;
        }
        break;
      case DW_TAG_pointer_type:
        /* A pointer with no type is a void* -- can't dereference it. */
        if (!dwarf_hasattr_integrate(typedie, DW_AT_type) ||
            !dwarf_die_type(typedie, typedie)) {
          clog << "invalid access pointer " << fields[i] << endl;
          return false;
        }
        field.pointer = true;
        break;
      case DW_TAG_array_type:
        // TODO: array element access is not resolved yet
        clog << "unsupported array access " << fields[i] << endl;
        return false;
      case DW_TAG_structure_type:
      case DW_TAG_union_type:
      case DW_TAG_class_type: {
        if (dwarf_hasattr(typedie, DW_AT_declaration)) {
          Dwarf_Die *tmpdie = resolve_typedecl(typedie);
          if (tmpdie == NULL) {
            clog << "couldn't resolve type at " << fields[i] << endl;
            return false;
          }

          *typedie = *tmpdie;
        }
        int member_offset = 0;
        if (!find_class_member(vardie, typedie, fields[i], member_offset)) {
          clog << "failed to find member location for " << fields[i] << endl;
          return false;
        }
        field.offset = member_offset;
        res.push_back(field);
        field = {0, false};

        ++i;
        if (i < (int)fields.size() && !dwarf_die_type(vardie, typedie)) {
          cerr << "Error: failed to resolve type of field " << fields[i - 1] << endl;
          return false;
        }
      } break;
      case DW_TAG_enumeration_type:
      case DW_TAG_base_type:
        clog << "invalid access enum or base type " << fields[i] << endl;
        return false;
      default:
        clog << "unexpected type " << fields[i] << endl;
        return false;
    }
  }
  return true;
}

bool DwarfParser::filter_func(const string &funcname) {
  for (const auto &x : probes) {
    size_t found = x.first.find_last_of(":");
    string name = x.first.substr(found + 1);
    if (funcname == name) return true;
  }
  return false;
}

bool DwarfParser::filter_cu(const string &unitname) {
  size_t found = unitname.find_last_of("/");
  string name = unitname.substr(found + 1);

  for (const auto &x : probe_units) {
    if (x == name) return true;
  }
  return false;
}

std::string special_inlined_function_scope(const char *funcname){
  if (strcmp(funcname, "log_latency") == 0)
    return "BlueStore";
  if (strcmp(funcname, "log_latency_fn") == 0)
    return "BlueStore";
  return "";
}

// implement the callback function handle_attr
static int handle_attr(Dwarf_Attribute *attr, void *data) {
  (void)data;
  unsigned int code = dwarf_whatattr(attr);
  unsigned int form = dwarf_whatform(attr);
  // print code name and form name
  printf("  code: %s, form: %s\n", DwarfParser::dwarf_attr_string(code), DwarfParser::dwarf_form_string(form));
  return 0;
}

static int handle_function(Dwarf_Die *die, void *data) {
  assert(data != NULL);
  DwarfParser *dp = (DwarfParser *)data;
  const char *funcname = dwarf_diename(die);
  if (!funcname || !dp->filter_func(funcname)) return 0;
  Dwarf_Die func_abstract = *die;
  // in case of compiler's lto optimization, need to find the abstract function die 
  // in the source code module
  if (dwarf_hasattr(die, DW_AT_abstract_origin)) {
    Dwarf_Attribute attr_mem;
    Dwarf_Attribute *tmpattr =
        dwarf_attr_integrate(die, DW_AT_abstract_origin, &attr_mem);
    Dwarf_Die tmp;
    if (dwarf_formref_die(tmpattr, &tmp) != nullptr) func_abstract = tmp;
  }

  Dwarf_Die func_spec = func_abstract;
  if (dwarf_hasattr(&func_abstract, DW_AT_specification)) {
    Dwarf_Attribute attr_mem;
    Dwarf_Attribute *tmpattr =
        dwarf_attr_integrate(&func_abstract, DW_AT_specification, &attr_mem);
    Dwarf_Die tmp;
    if (dwarf_formref_die(tmpattr, &tmp) != nullptr) func_spec = tmp;
  }
  Dwarf_Die *scopes = nullptr;
  int nscopes = dwarf_getscopes_die(&func_spec, &scopes);
  
  string fullname = funcname;

  if (nscopes > 1 && scopes != nullptr) {
    string scopename = special_inlined_function_scope(funcname);
    if (dwarf_tag(&scopes[1]) == DW_TAG_class_type || 
                    dwarf_tag(&scopes[1]) == DW_TAG_structure_type) {
      if (const char *name = dwarf_diename(&scopes[1])) scopename = name;
    }
    if (!scopename.empty()) {
      fullname = scopename + "::" + fullname;
    
    }
  }
  free(scopes);

  // debug: printf("function fullname is %s\n", fullname.c_str());
  if (dp->probes.find(fullname) == dp->probes.end()) {
    return 0;
  }

  //TODO Need to find all the instances of the inlined function, now we just filter those inline function
  if (dwarf_func_inline(die) != 0) {
     // Refer to elfutils/tests: we can iterate all inlined instances via below function
     // dwarf_func_inline_instances(die, &handle_instance, NULL);
     return 0;
  } 
  
  if (dwarf_getattrs(die, handle_attr, NULL, 0) != 1) {
    cerr << "dwarf_getattrs failed" << endl;
  }

  // TODO need to check if the class name matches
  Dwarf_Addr pc;
  if (!dp->find_prologue(die, pc)) {
    // LTO optimization will not generate the low_pc/high_pc/rangs for the abstract function
    return 0;
  }
  Dwarf_Addr file_offset = 0;
  if (!dp->vaddr_to_file_offset(pc, file_offset)) {
    return DWARF_CB_ABORT;
  }
  auto &func2pc = dp->mod_func2pc[dp->cur_mod_name];
  func2pc[fullname] = file_offset;

  auto &func2vf = dp->mod_func2vf[dp->cur_mod_name];
  auto &vf = func2vf[fullname];
  auto arr = dp->probes[fullname];
  vf.resize(arr.size());

  for (int i = 0; i < (int)arr.size(); ++i) {
    string varname = arr[i][0];
    Dwarf_Die vardie, typedie;
    VarLocation varloc;
    if (!dp->translate_param_location(die, varname, pc, vardie, varloc)) {
      return DWARF_CB_ABORT;
    }
    vf[i].varloc = varloc;

    if (arr[i].size() > 1) {
      if (!dp->dwarf_die_type(&vardie, &typedie)) {
        cerr << "Error: failed to resolve type for param " << varname
             << " in " << fullname << endl;
        return DWARF_CB_ABORT;
      }
      if (!dp->translate_fields(&vardie, &typedie, arr[i], vf[i].fields)) {
        return DWARF_CB_ABORT;
      }
      // A register-indirect non-pointer parameter at offset 0 (e.g. DW_OP_breg4 0
      // for a non-trivially-copyable class like OpRequestRef passed by invisible
      // reference) already has its object address directly in varloc.reg with no
      // offset addition or pointer dereference needed in fetch_var_member_addr().
      // Normalize stack=false so generated DWARF JSON stays consistent with the
      // canonical reference format while preserving stack=true whenever offset != 0
      // or the variable itself is a pointer stored in memory.
      if (vf[i].varloc.stack && vf[i].varloc.offset == 0 &&
          vf[i].fields.size() > 1 && !vf[i].fields[1].pointer) {
        vf[i].varloc.stack = false;
      }
    } else {
      vf[i].fields.assign(1, Field{0, false});
    }
  }
  return DWARF_CB_OK;
}

bool DwarfParser::translate_expr(Dwarf_Attribute *fb_attr,
                                 const Dwarf_Op *expr, size_t exprlen,
                                 Dwarf_Addr pc, VarLocation &varloc) {
  assert(expr != NULL && exprlen > 0);
  if (exprlen != 1) {
    cerr << "Error: unsupported multi-op DWARF expression (len=" << exprlen
         << ", first atom=0x" << std::hex << static_cast<unsigned>(expr[0].atom)
         << std::dec << ")" << endl;
    return false;
  }

  int atom = expr->atom;

  switch (atom) {
    case DW_OP_reg0 ... DW_OP_reg31:
      varloc.reg = expr->atom - DW_OP_reg0;
      break;

    case DW_OP_regx:
      varloc.reg = static_cast<int>(expr->number);
      break;

    case DW_OP_breg0 ... DW_OP_breg31:
      varloc.reg = expr->atom - DW_OP_breg0;
      varloc.offset = static_cast<int>(static_cast<Dwarf_Sword>(expr->number));
      varloc.stack = true;
      break;

    case DW_OP_bregx:
      varloc.reg = static_cast<int>(expr->number);
      varloc.offset = static_cast<int>(static_cast<Dwarf_Sword>(expr->number2));
      varloc.stack = true;
      break;

    case DW_OP_fbreg: {
      Dwarf_Op *fb_expr = nullptr;
      size_t fb_exprlen = 0;
      int res = fb_attr ? dwarf_getlocation_addr(fb_attr, pc, &fb_expr, &fb_exprlen, 1) : -1;
      if (res != 1 || fb_expr == nullptr || fb_exprlen == 0) {
        cerr << "Error: translate_expr failed to get fb_expr" << endl;
        return false;
      }

      if (!translate_expr(nullptr, fb_expr, fb_exprlen, pc, varloc)) return false;
      varloc.offset += static_cast<int>(static_cast<Dwarf_Sword>(expr->number));
      varloc.stack = true;
    } break;

    case DW_OP_call_frame_cfa: {
      Dwarf_Op *cfa_ops = NULL;
      size_t cfa_nops = 0;
      // Try .debug_frame first
      Dwarf_Frame *frame = NULL;
      if (cfi_debug != NULL) {
        Dwarf_Addr cfi_pc = pc + cur_mod_bias - cfi_debug_bias;
        if (dwarf_cfi_addrframe(cfi_debug, cfi_pc, &frame) == 0) {
          if (dwarf_frame_cfa(frame, &cfa_ops, &cfa_nops) != 0) {
            cfa_ops = NULL;
            cfa_nops = 0;
          }
        } else {
          cerr << "dwarf_frame_cfa add debug frame failed" << endl;
        }
      }

      if ((cfa_ops == NULL || cfa_nops == 0) && cfi_eh != NULL) {
        free(frame);
        frame = NULL;
        Dwarf_Addr cfi_pc = pc + cur_mod_bias - cfi_eh_bias;
        if (dwarf_cfi_addrframe(cfi_eh, cfi_pc, &frame) == 0) {
          if (dwarf_frame_cfa(frame, &cfa_ops, &cfa_nops) != 0) {
            cfa_ops = NULL;
            cfa_nops = 0;
          }
        } else {
          cerr << "dwarf_frame_cfa add eh frame failed" << endl;
        }
      }

      if (cfa_ops == NULL || cfa_nops == 0) {
        free(frame);
        cerr << "translate_expr: could not resolve call frame CFA" << endl;
        return false;
      }

      bool ok = translate_expr(nullptr, cfa_ops, cfa_nops, pc, varloc);
      free(frame);
      return ok;
    }

    case DW_OP_plus_uconst:
      varloc.offset = static_cast<int>(expr->number);
      break;

    default:
      cerr << "Error: unsupported DWARF expression opcode 0x" << std::hex
           << static_cast<unsigned>(atom) << std::dec << endl;
      return false;
  }
  return true;
}

void DwarfParser::set_debuginfo_path(const string &path) {
  debuginfo_path = path;
  if (!debuginfo_path.empty()) {
    debuginfo_path_ptr = debuginfo_path.data();
    dwfl_callbacks.debuginfo_path = &debuginfo_path_ptr;
  } else {
    debuginfo_path_ptr = nullptr;
    dwfl_callbacks.debuginfo_path = nullptr;
  }
}

Dwfl *DwarfParser::create_dwfl(const char *fname) {
  Dwfl *dwfl = dwfl_begin(&dwfl_callbacks);
  if (!dwfl) return nullptr;

  if (dwfl_report_offline(dwfl, fname, fname, -1) == NULL) {
    cerr << "dwfl_report_offline open dwfl failed" << endl;
    dwfl_end(dwfl);
    return nullptr;
  }
  dwfl_report_end(dwfl, NULL, NULL);

  return dwfl;
}


static int preprocess_module(Dwfl_Module *dwflmod, void **userdata,
                         const char *name, Dwarf_Addr base, void *arg) {
  (void)userdata;
  (void)name;
  (void)base;

  DwarfParser *dp = (DwarfParser *)arg;
  assert(dwflmod != NULL && dp != NULL);

  dp->cur_mod = dwflmod;
  const char* mod_path = dwfl_module_info(dwflmod, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
  if (!mod_path) return DWARF_CB_ABORT;
  dp->cur_mod_name = get_basename(mod_path);
  Dwarf_Addr modbias;
  Dwarf *dwarf = dwfl_module_getdwarf(dwflmod, &modbias);

  if (!dwarf) {
    cerr << "Warning: no DWARF debuginfo for " << mod_path
         << ", skipping module" << endl;
    dp->missing_dwarf_modules++;
    return DWARF_CB_OK;
  }
  dp->parsed_dwarf_modules++;


  dp->traverse_module(dwflmod, dwarf, true); 
  for (const auto& type_name : dp->requested_type_sizes) {
    int size = dp->resolve_type_size(dwflmod, type_name);
    if (size > 0)
      dp->mod_type_sizes[dp->cur_mod_name][type_name] = size;
  }
  for (const auto& [type_name, path] : dp->requested_member_offsets) {
    int off = dp->resolve_member_offset(dwflmod, type_name, path);
    // A zero offset is legitimate (first member), so accept >= 0 here --
    // unlike type sizes, where 0 means "not found".
    if (off >= 0) {
      dp->mod_member_offsets[dp->cur_mod_name]
                            [DwarfParser::member_offset_key(type_name, path)] =
          static_cast<uint32_t>(off);
    }
  }
  return 0;
}


static int handle_module(Dwfl_Module *dwflmod, void **userdata,
                         const char *name, Dwarf_Addr base, void *arg) {
  (void)userdata;
  (void)name;
  (void)base;

  DwarfParser *dp = (DwarfParser *)arg;
  assert(dwflmod != NULL && dp != NULL);

  dp->cur_mod = dwflmod;
  const char* mod_path = dwfl_module_info(dwflmod, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
  if (!mod_path) return DWARF_CB_ABORT;
  dp->cur_mod_name = get_basename(mod_path);
  Dwarf_Addr modbias;
  Dwarf *dwarf = dwfl_module_getdwarf(dwflmod, &modbias);

  if (!dwarf) {
    return DWARF_CB_OK;
  }
  dp->cur_mod_bias = modbias;
  dp->cfi_debug = dwfl_module_dwarf_cfi(dwflmod, &dp->cfi_debug_bias);
  dp->cfi_eh = dwfl_module_eh_cfi(dwflmod, &dp->cfi_eh_bias);

  int start_time = clock();

  Dwarf_Off offset = 0;
  Dwarf_Off next_offset;
  size_t header_size;
  Dwarf_Die cu_die;

  while (dwarf_nextcu(dwarf, offset, &next_offset, &header_size, nullptr,
                      nullptr, nullptr) == 0) {
    if (dwarf_offdie(dwarf, offset + header_size, &cu_die) != nullptr) {
      string cu_name = dwarf_diename(&cu_die) ?: "<unknown>";
      //cout << "handle_module cu name " << cu_name << endl;
      if (dp->filter_cu(cu_name) || cu_name == "<artificial>") {
        //cout << "cu name " << cu_name << endl;
        dp->cur_cu = &cu_die;
        if (dwarf_getfuncs(&cu_die, (int (*)(Dwarf_Die *, void *))handle_function,
                           dp, 0) != 0) {
          dp->cur_cu = nullptr;
          return DWARF_CB_ABORT;
        }
      }
    }
    offset = next_offset;
  }
  dp->cur_cu = nullptr;
  int end_process_funcs_time = clock();

  clog << "process functions take "
       << (end_process_funcs_time - start_time) / double(CLOCKS_PER_SEC) * 1000
       << endl;
  return DWARF_CB_OK;
}

int DwarfParser::parse(bool require_all_modules) {
  if (dwfls.empty()) return -1;
  if(getenv("DEBUGINFOD_URLS") == NULL) {
    //If the DEBUGINFOD_URLS is not set, set it to https://debuginfod.ubuntu.com as default
    setenv("DEBUGINFOD_URLS", "https://debuginfod.ubuntu.com", 0);
  }

  parsed_dwarf_modules = 0;
  missing_dwarf_modules = 0;

  for (auto dwfl: dwfls) {
    if (dwfl_getmodules(dwfl, preprocess_module, this, 0) != 0) {
      return -1;
    }
  }
  if (parsed_dwarf_modules == 0) {
    cerr << "Error: no modules had DWARF debuginfo; please ensure debug symbols are installed" << endl;
    return -1;
  }
  if (require_all_modules && missing_dwarf_modules > 0) {
    cerr << "Error: " << missing_dwarf_modules
         << " module(s) lacked DWARF debuginfo; refusing incomplete parse" << endl;
    return -1;
  }
  for (auto dwfl: dwfls) {
    if (dwfl_getmodules(dwfl, handle_module, this, 0) != 0) {
      return -1;
    }
  }
  return 0;
}

bool DwarfParser::add_module(string path) {
  const char *fname = path.c_str();
  if (access(fname, R_OK) != 0) {
    cerr << "cannot open input file " << fname << endl;
    return false;
  }

  // Remember the full path keyed by basename so export_to_json() can locate
  // the on-disk ELF later for build-id extraction without re-resolving it.
  mod_path[get_basename(path)] = path;

  Dwfl *dwfl = create_dwfl(fname);
  if (dwfl == nullptr) return false;
  dwfls.push_back(dwfl);
  return true;
}

DwarfParser::DwarfParser(probes_t ps, vector<string> pus)
    : probe_units(std::move(pus)),
      probes(std::move(ps)) {
}

DwarfParser::~DwarfParser() {
  for (auto *dwfl : dwfls) {
    dwfl_end(dwfl);
  }
}

void DwarfParser::export_to_json(const std::string& filename, const std::string& version) {
    json j;

    // Add version information first if provided (will appear at the top)
    if (!version.empty()) {
        j["version"] = version;
    }

    // Record the host architecture so the consumer can refuse the JSON on a
    // mismatched target (build-id keying is per-arch by construction, but
    // tooling that looks at the file as data still benefits from the field).
    std::string arch = get_host_arch();
    if (!arch.empty()) {
        j["arch"] = arch;
    }

    std::set<std::string> modules;
    for (const auto& [module, unused] : mod_func2pc) {
        (void)unused;
        modules.insert(module);
    }
    for (const auto& [module, unused] : mod_func2vf) {
        (void)unused;
        modules.insert(module);
    }
    for (const auto& [module, unused] : mod_type_sizes) {
        (void)unused;
        modules.insert(module);
    }
    for (const auto& [module, unused] : mod_member_offsets) {
        (void)unused;
        modules.insert(module);
    }

    for (const auto& module : modules) {
        json module_obj;

        // Read the on-disk ELF build-id for this module.  mod_path is
        // populated by add_module(); empty if the JSON was loaded from a
        // file (export-then-export round-trip), in which case we cannot
        // compute a build-id and the field is omitted.
        auto path_it = mod_path.find(module);
        if (path_it != mod_path.end()) {
            std::string bid = get_elf_build_id(path_it->second);
            if (!bid.empty()) {
                module_obj["build_id"] = bid;
            }
        }

        // Add function addresses (mod_func2pc)
        json pc_obj = json::object();
        if (mod_func2pc.count(module) > 0) {
            for (const auto& func_pc : mod_func2pc[module]) {
                pc_obj[func_pc.first] = func_pc.second;
            }
        }
        module_obj["func2pc"] = pc_obj;

        json type_sizes_obj = json::object();
        auto sizes_it = mod_type_sizes.find(module);
        if (sizes_it != mod_type_sizes.end()) {
            for (const auto& [type_name, size] : sizes_it->second) {
                type_sizes_obj[type_name] = size;
            }
        }
        module_obj["type_sizes"] = type_sizes_obj;

        json member_offsets_obj = json::object();
        auto offsets_it = mod_member_offsets.find(module);
        if (offsets_it != mod_member_offsets.end()) {
            for (const auto& [key, offset] : offsets_it->second) {
                member_offsets_obj[key] = offset;
            }
        }
        module_obj["member_offsets"] = member_offsets_obj;

        // Add function variable fields (mod_func2vf)
        json vf_obj = json::object();
        for (const auto& func_pair : mod_func2vf[module]) {
            const std::string& function = func_pair.first;
            json func_obj;

            // Convert vector of VarFields to JSON array
            json vars_array = json::array();
            for (const auto& var_field : func_pair.second) {
                json var_obj;
                
                // Store VarLocation
                var_obj["location"] = {
                    {"reg", var_field.varloc.reg},
                    {"offset", var_field.varloc.offset},
                    {"stack", var_field.varloc.stack}
                };

                // Store Fields
                json fields_array = json::array();
                for (const auto& field : var_field.fields) {
                    fields_array.push_back({
                        {"offset", field.offset},
                        {"pointer", field.pointer}
                    });
                }
                var_obj["fields"] = fields_array;

                vars_array.push_back(var_obj);
            }
            func_obj["var_fields"] = vars_array;
            vf_obj[function] = func_obj;
        }
        module_obj["func2vf"] = vf_obj;

        j[module] = module_obj;
    }

    // Write to file
    std::ofstream out(filename);
    if (!out.is_open()) {
        std::cerr << "Failed to open output file: " << filename << std::endl;
        return;
    }
    out << j.dump(2);  // The '2' parameter adds indentation for pretty printing
    out.close();
}

bool DwarfParser::import_from_json(const std::string& filename, const std::string& expected_version) {
    try {
        // Read JSON file
        std::ifstream input(filename);
        if (!input.is_open()) {
            std::cerr << "Failed to open input file: " << filename << std::endl;
            return false;
        }
        
        json j;
        input >> j;
        input.close();

        // Check version compatibility if expected_version is provided
        if (!expected_version.empty()) {
            if (j.contains("version")) {
                std::string json_version = j["version"].get<std::string>();
                if (json_version != expected_version) {
                    std::cerr << "Version mismatch! JSON file version: " << json_version 
                              << ", Expected version: " << expected_version << std::endl;
                    std::cerr << "The JSON file was generated for a different version of the library." << std::endl;
                    std::cerr << "Please regenerate the JSON file or use the correct library version." << std::endl;
                    return false;
                }
                std::cout << "Version check passed: " << json_version << std::endl;
            } else {
                std::cerr << "Error: JSON file does not contain version information." << std::endl;
                std::cerr << "Expected version: " << expected_version << std::endl;
                return false;
            }
        }

        // Clear existing data
        mod_func2pc.clear();
        mod_func2vf.clear();
        mod_type_sizes.clear();

        // Parse JSON structure
        for (const auto& [module, module_data] : j.items()) {
            // Skip top-level metadata (version, arch, future additions).
            // Only iterate entries that look like module objects, i.e. have
            // func2pc and/or func2vf children.  More robust than a hard-coded
            // skip-list as new metadata fields are added.
            if (!module_data.is_object()) {
                continue;
            }
            if (!module_data.contains("func2pc") && !module_data.contains("func2vf")) {
                continue;
            }

            // Convert absolute path to basename for backward compatibility
            // Legacy JSON files use full paths (e.g., "/usr/bin/ceph-osd")
            // New code expects basenames (e.g., "ceph-osd")
            std::string key = get_basename(module);

            // Import func2pc data
            if (module_data.contains("func2pc")) {
                const auto& pc_obj = module_data["func2pc"];
                for (const auto& [func_name, addr] : pc_obj.items()) {
                    mod_func2pc[key][func_name] = addr.get<Dwarf_Addr>();
                }
            }

            if (module_data.contains("type_sizes")) {
                for (const auto& [type_name, size] :
                     module_data["type_sizes"].items()) {
                    mod_type_sizes[key][type_name] = size.get<uint32_t>();
                }
            }

            if (module_data.contains("member_offsets")) {
                for (const auto& [member_key, offset] :
                     module_data["member_offsets"].items()) {
                    mod_member_offsets[key][member_key] =
                        offset.get<uint32_t>();
                }
            }

            // Import func2vf data
            if (module_data.contains("func2vf")) {
                const auto& vf_obj = module_data["func2vf"];
                for (const auto& [func_name, func_data] : vf_obj.items()) {
                    std::vector<VarField> var_fields;
                    
                    for (const auto& var_field_json : func_data["var_fields"]) {
                        VarField var_field;
                        
                        // Parse VarLocation
                        const auto& loc = var_field_json["location"];
                        var_field.varloc.reg = loc["reg"].get<int>();
                        var_field.varloc.offset = loc["offset"].get<int>();
                        var_field.varloc.stack = loc["stack"].get<bool>();

                        // Parse Fields
                        for (const auto& field_json : var_field_json["fields"]) {
                            Field field;
                            field.offset = field_json["offset"].get<int>();
                            field.pointer = field_json["pointer"].get<bool>();
                            var_field.fields.push_back(field);
                        }

                        var_fields.push_back(var_field);
                    }

                    mod_func2vf[key][func_name] = var_fields;
                }
            }
        }

        return true;
    } catch (const json::exception& e) {
        std::cerr << "JSON parsing error: " << e.what() << std::endl;
        return false;
    } catch (const std::exception& e) {
        std::cerr << "Error importing from JSON: " << e.what() << std::endl;
        return false;
    }
}

// Find the embedded entry whose per-module build-ids match the caller's set,
// or nullptr if none.  Shared by import_from_embedded() (which then loads the
// data) and is_embedded_traceable() (which only reports the verdict).
static const EmbeddedVersion* find_embedded_match(
    const std::vector<std::pair<std::string, std::string>>& modules,
    const std::string& trace_type) {
    const EmbeddedVersion* versions = nullptr;
    int count = 0;

    if (trace_type == "osdtrace") {
        versions = EMBEDDED_OSDTRACE_VERSIONS;
        count = EMBEDDED_OSDTRACE_COUNT;
    } else if (trace_type == "radostrace") {
        versions = EMBEDDED_RADOSTRACE_VERSIONS;
        count = EMBEDDED_RADOSTRACE_COUNT;
    } else {
        return nullptr;
    }

    // Build the caller's (basename, build-id) set.  An empty build-id on
    // the caller side means we couldn't read the note from the target
    // binary (snap-mounted readonly squashfs that lacks one, stripped
    // image, etc.) — refuse the lookup in that case so we don't accept a
    // partial match against an embedded entry whose own build-id is also
    // empty (legacy JSON).
    std::set<std::pair<std::string, std::string>> want;
    for (const auto& m : modules) {
        if (m.second.empty()) {
            return nullptr;
        }
        want.emplace(m.first, m.second);
    }
    if (want.empty()) {
        return nullptr;
    }

    // Linear scan: an entry matches iff every module the caller asked for
    // (`want`) is present in the entry with the same build-id, i.e. want is a
    // subset of the entry's modules.  Callers pass a single identifying
    // library — libceph-common.so.2 for radostrace, ceph-osd for osdtrace —
    // whose build-id pins the exact package build; an entry may carry extra
    // modules (e.g. pre-20.2 radostrace entries also hold librbd/librados,
    // which import_from_embedded loads too) that the caller need not name.
    // The per-module build-id pins identity, so this can't confuse two
    // different package versions.  Any empty build-id in the embedded data is
    // skipped, so legacy JSONs predating the build-id scheme never match.
    for (int i = 0; i < count; ++i) {
        const EmbeddedVersion& v = versions[i];
        if (v.num_modules == 0) continue;

        std::set<std::pair<std::string, std::string>> have;
        for (int m = 0; m < v.num_modules; ++m) {
            const char* bid = v.modules[m].build_id;
            if (bid && *bid != '\0') have.emplace(v.modules[m].module_name, bid);
        }

        bool all_match = true;
        for (const auto& w : want) {
            if (have.find(w) == have.end()) { all_match = false; break; }
        }
        if (all_match) {
            return &v;
        }
    }

    return nullptr;
}

bool DwarfParser::import_from_embedded(
    const std::vector<std::pair<std::string, std::string>>& modules,
    const std::string& trace_type,
    std::string* matched_version_out) {
    const EmbeddedVersion* match = find_embedded_match(modules, trace_type);
    if (!match) {
        return false;
    }

    // Marker line preserves the "Using embedded DWARF data" prefix that
    // tests (and downstream log consumers) grep for; the detailed
    // per-module build-ids follow so a failing trace can be correlated
    // with the exact embedded entry that was used.
    std::clog << "Using embedded DWARF data (version "
              << (match->version ? match->version : "?")
              << ", arch " << (match->arch && *match->arch ? match->arch : "unspecified")
              << "):" << std::endl;
    for (int m = 0; m < match->num_modules; ++m) {
        std::clog << "  " << match->modules[m].module_name
                  << " build-id " << match->modules[m].build_id << std::endl;
    }

    // Clear existing data
    mod_func2pc.clear();
    mod_func2vf.clear();
    mod_type_sizes.clear();
    mod_member_offsets.clear();

    // Populate from embedded data
    for (int m = 0; m < match->num_modules; ++m) {
        const auto& mod = match->modules[m];
        std::string mod_name(mod.module_name);

        for (int t = 0; t < mod.num_type_sizes; ++t) {
            mod_type_sizes[mod_name][mod.type_sizes[t].type_name] =
                mod.type_sizes[t].size;
        }

        for (int o = 0; o < mod.num_member_offsets; ++o) {
            mod_member_offsets[mod_name][mod.member_offsets[o].member_key] =
                mod.member_offsets[o].offset;
        }

        // Import func2pc
        for (int f = 0; f < mod.num_func2pc; ++f) {
            mod_func2pc[mod_name][mod.func2pc[f].func_name] = mod.func2pc[f].addr;
        }

        // Import func2vf
        for (int f = 0; f < mod.num_func2vf; ++f) {
            const auto& fvf = mod.func2vf[f];
            std::vector<VarField> var_fields;

            for (int v = 0; v < fvf.num_var_fields; ++v) {
                VarField vf;
                vf.varloc.reg = fvf.var_fields[v].location.reg;
                vf.varloc.offset = fvf.var_fields[v].location.offset;
                vf.varloc.stack = fvf.var_fields[v].location.stack;

                for (int fi = 0; fi < fvf.var_fields[v].num_fields; ++fi) {
                    Field field;
                    field.offset = fvf.var_fields[v].fields[fi].offset;
                    field.pointer = fvf.var_fields[v].fields[fi].pointer;
                    vf.fields.push_back(field);
                }

                var_fields.push_back(vf);
            }

            mod_func2vf[mod_name][fvf.func_name] = var_fields;
        }
    }

    if (matched_version_out && match->version) {
        *matched_version_out = match->version;
    }

    return true;
}

void DwarfParser::list_embedded_versions(const std::string& trace_type) {
    const EmbeddedVersion* versions = nullptr;
    int count = 0;

    if (trace_type == "osdtrace") {
        versions = EMBEDDED_OSDTRACE_VERSIONS;
        count = EMBEDDED_OSDTRACE_COUNT;
    } else if (trace_type == "radostrace") {
        versions = EMBEDDED_RADOSTRACE_VERSIONS;
        count = EMBEDDED_RADOSTRACE_COUNT;
    } else {
        std::cerr << "Unknown trace type: " << trace_type << std::endl;
        return;
    }

    std::cout << count << " Ceph version(s) with embedded " << trace_type
              << " DWARF data:" << std::endl;
    printf("  %-32s %-8s %-22s %s\n", "VERSION", "ARCH", "MODULE", "BUILD ID");
    printf("  %-32s %-8s %-22s %s\n",
                "--------------------------------", "--------",
                "----------------------", "----------------------------------------");
    for (int i = 0; i < count; ++i) {
        const EmbeddedVersion& v = versions[i];
        const char* ver = (v.version && *v.version) ? v.version : "(unknown)";
        const char* arch = (v.arch && *v.arch) ? v.arch : "-";
        if (v.num_modules == 0) {
            printf("  %-32s %-8s %-22s %s\n", ver, arch, "-", "-");
            continue;
        }
        // One row per module; repeat version/arch only on the first row so a
        // multi-module entry (radostrace) reads as a single grouped record.
        for (int m = 0; m < v.num_modules; ++m) {
            const char* mod = v.modules[m].module_name ? v.modules[m].module_name : "-";
            const char* bid = (v.modules[m].build_id && *v.modules[m].build_id)
                                  ? v.modules[m].build_id : "(none)";
            printf("  %-32s %-8s %-22s %s\n",
                        m == 0 ? ver : "", m == 0 ? arch : "", mod, bid);
        }
    }
}

bool DwarfParser::is_embedded_traceable(
    const std::vector<std::pair<std::string, std::string>>& modules,
    const std::string& trace_type,
    std::string* matched_version_out) {
    const EmbeddedVersion* match = find_embedded_match(modules, trace_type);
    if (!match) {
        return false;
    }
    if (matched_version_out && match->version) {
        *matched_version_out = match->version;
    }
    return true;
}

const char* DwarfParser::dwarf_attr_string(unsigned int attrnum) {
  switch (attrnum) {
    #define DWARF_ONE_KNOWN_DW_AT(NAME, CODE) case CODE: return  "DW_AT_"#NAME;
    DWARF_ALL_KNOWN_DW_AT
    #undef DWARF_ONE_KNOWN_DW_AT
    default:
      return "DW_AT_<unknown>";
  }
}

const char* DwarfParser::dwarf_form_string(unsigned int form) {
  switch (form) {
    #define DWARF_ONE_KNOWN_DW_FORM(NAME, CODE) case CODE: return "DW_FORM_"#NAME;
    DWARF_ALL_KNOWN_DW_FORM
    #undef DWARF_ONE_KNOWN_DW_FORM
    default:
      return "DW_FORM_<unknown>";
  }
}
