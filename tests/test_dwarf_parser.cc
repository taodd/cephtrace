#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <linux/types.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "bpf_ceph_types.h"
#include "dwarf_parser.h"
#include "utils.h"

namespace {

std::string make_temp_dir() {
  char tmpl[] = "/tmp/cephtrace_dwarf_test_XXXXXX";
  char *dir = mkdtemp(tmpl);
  assert(dir != nullptr);
  return std::string(dir);
}

void write_fixture_source(const std::string &path) {
  std::ofstream out(path);
  assert(out.is_open());
  out << R"CPP(
#include <cstdint>

struct EmptyBase {};

struct FirstBase {
  uint64_t pad0;
  uint64_t pad1;
};

struct SecondBase {
  uint32_t tag;
  uint64_t value;
};

struct AnonHolder {
  uint32_t header;
  union {
    struct {
      uint64_t anon_off;
      uint64_t anon_len;
    };
    uint64_t raw_word;
  };
};

union NamedUnion {
  uint32_t as_u32;
  uint64_t as_u64;
  uint32_t low_bits : 4;
};

struct MsgBase {
  uint32_t kind;
};

struct DerivedPayload : EmptyBase, FirstBase, SecondBase {
  AnonHolder holder;
  NamedUnion u;
  MsgBase *msg;
};

struct DerivedMsg : MsgBase {
  uint64_t secret_id;
};

struct RefHandle {
  DerivedPayload *px;
  explicit RefHandle(DerivedPayload *p) : px(p) {}
  __attribute__((noinline)) RefHandle(const RefHandle &o) : px(o.px) {
    asm volatile("" : "+r"(px) : : "memory");
  }
  __attribute__((noinline)) ~RefHandle() {
    asm volatile("" : "+r"(px) : : "memory");
  }
};

struct ShadowBase {
  uint64_t shadowed;
};

struct ShadowDerived : ShadowBase {
  uint64_t pad;
  union {
    struct {
      uint64_t shadowed;
    };
    uint64_t raw;
  };
};

struct Worker {
  volatile uint64_t sink;

  __attribute__((noinline))
  uint64_t probe_target(DerivedPayload *p) {
    DerivedMsg *dm = static_cast<DerivedMsg *>(p->msg);
    sink = p->value + p->holder.anon_len + p->u.as_u64 + dm->secret_id;
    return sink;
  }

  __attribute__((noinline))
  uint64_t probe_ref(RefHandle h) {
    asm volatile("" : "+r"(h.px) : : "memory");
    sink = h.px->value;
    return sink;
  }

  __attribute__((noinline))
  uint64_t probe_shadow(ShadowDerived *s) {
    asm volatile("" : "+r"(s) : : "memory");
    sink = s->shadowed;
    return sink;
  }
};

extern "C" uint64_t run_shadow(ShadowDerived *s) {
  Worker w{0};
  return w.probe_shadow(s);
}

extern "C" uint64_t run_fixture(DerivedPayload *p) {
  Worker w{0};
  RefHandle h(p);
  return w.probe_target(p) + w.probe_ref(h);
}

#ifdef BUILD_MAIN
int main() {
  DerivedMsg dm{};
  dm.kind = 1;
  dm.secret_id = 42;
  DerivedPayload p{};
  p.value = 7;
  p.holder.anon_len = 9;
  p.u.as_u64 = 11;
  p.msg = &dm;
  return run_fixture(&p) == 0;
}
#endif
)CPP";
  out.close();
}

void run_cmd(const std::string &cmd) {
  int rc = std::system(cmd.c_str());
  if (rc != 0) {
    std::cerr << "Command failed (" << rc << "): " << cmd << std::endl;
    std::abort();
  }
}

void verify_parsed_offsets(const std::string &bin_path, bool expect_stack_param) {
  DwarfParser::probes_t probes = {
      {"Worker::probe_target",
       {{"p", "value"},
        {"p", "holder", "anon_off"},
        {"p", "holder", "anon_len"},
        {"p", "u", "as_u64"},
        {"p", "msg", "cast:DerivedMsg", "secret_id"}}}};
  DwarfParser dp(probes, {"fixture.cc"});
  dp.request_type_size("DerivedPayload");
  dp.request_member_offset("DerivedPayload", {"holder", "anon_len"});

  assert(dp.add_module(bin_path));
  assert(dp.parse() == 0);

  std::string mod = get_basename(bin_path);
  auto pc_it = dp.mod_func2pc[mod].find("Worker::probe_target");
  assert(pc_it != dp.mod_func2pc[mod].end());
  Dwarf_Addr file_off = pc_it->second;
  assert(file_off > 0);

  struct stat st = {};
  assert(stat(bin_path.c_str(), &st) == 0);
  assert(file_off < static_cast<Dwarf_Addr>(st.st_size));

  const auto &vfs = dp.mod_func2vf[mod]["Worker::probe_target"];
  assert(vfs.size() == 5);

  for (const auto &vf : vfs) {
    assert(vf.varloc.stack == expect_stack_param);
  }

  // FirstBase is 16 bytes, EmptyBase uses EBO (0 bytes), SecondBase::tag is
  // at +0 (4 bytes) + 4 bytes padding -> SecondBase::value is at +8 => 24.
  assert(vfs[0].fields.size() == 2);
  assert(vfs[0].fields[1].pointer == true);
  assert(vfs[0].fields[1].offset == 24);

  // DerivedPayload::holder starts at offset 32 (FirstBase 16 + SecondBase 16).
  // AnonHolder::header is 4 bytes + 4 padding -> anonymous union at +8.
  assert(vfs[1].fields.size() == 3);
  assert(vfs[1].fields[1].offset == 32);
  assert(vfs[1].fields[2].offset == 8);

  assert(vfs[2].fields.size() == 3);
  assert(vfs[2].fields[1].offset == 32);
  assert(vfs[2].fields[2].offset == 16);

  // NamedUnion::as_u64 has no DW_AT_data_member_location -> offset 0 inside u.
  assert(vfs[3].fields.size() == 3);
  assert(vfs[3].fields[1].offset == 56);
  assert(vfs[3].fields[2].offset == 0);

  // cast:DerivedMsg dereferences MsgBase* and resolves DerivedMsg::secret_id at +8.
  assert(vfs[4].fields.size() == 3);
  assert(vfs[4].fields[1].offset == 64);
  assert(vfs[4].fields[2].pointer == true);
  assert(vfs[4].fields[2].offset == 8);

  assert(dp.get_type_size(bin_path, "DerivedPayload") == 72);
  assert(dp.get_member_offset(bin_path, "DerivedPayload", {"holder", "anon_len"}) == 48);
}

} // namespace

int main() {
  // Never hit external debuginfod servers during unit tests.
  setenv("DEBUGINFOD_URLS", "", 1);

  std::string tmpdir = make_temp_dir();
  std::string src = tmpdir + "/fixture.cc";
  write_fixture_source(src);

  std::cout << "Running DwarfParser unit tests..." << std::endl;

  // Test 1: DWARF v4 -O0 shared library (stack params, CFI/fbreg, inheritance,
  // empty base, anonymous union/struct, named union, cast:)
  std::string so_o0 = tmpdir + "/libfixture_o0_dw4.so";
  run_cmd("g++ -shared -fPIC -g -gdwarf-4 -O0 " + src + " -o " + so_o0);
  verify_parsed_offsets(so_o0, /*expect_stack_param=*/true);
  std::cout << "  [PASS] Test 1: DWARF v4 -O0 stack/CFI/inheritance/union/anon/cast" << std::endl;

  // Test 2: DWARF v5 -O2 shared library (DW_FORM_loclistx, register params,
  // and non-trivially-copyable class parameter passed via DW_OP_breg* 0)
  std::string so_o2 = tmpdir + "/libfixture_o2_dw5.so";
  run_cmd("g++ -shared -fPIC -g -gdwarf-5 -O2 " + src + " -o " + so_o2);
  verify_parsed_offsets(so_o2, /*expect_stack_param=*/false);
  {
    DwarfParser::probes_t ref_probes = {
        {"Worker::probe_ref", {{"h", "px", "value"}}}};
    DwarfParser dp(ref_probes, {"fixture.cc"});
    assert(dp.add_module(so_o2));
    assert(dp.parse() == 0);
    const auto &vfs = dp.mod_func2vf[get_basename(so_o2)]["Worker::probe_ref"];
    assert(vfs.size() == 1);
    assert(vfs[0].varloc.stack == false);
    assert(vfs[0].varloc.offset == 0);
    assert(vfs[0].fields.size() == 3);
    assert(vfs[0].fields[1].pointer == false);
    assert(vfs[0].fields[1].offset == 0);
    assert(vfs[0].fields[2].pointer == true);
    assert(vfs[0].fields[2].offset == 24);
  }
  std::cout << "  [PASS] Test 2: DWARF v5 -O2 DW_FORM_loclistx, register params, and DW_OP_breg* 0" << std::endl;

  // Test 3: Non-PIE executable where p_vaddr != p_offset (verifies vaddr_to_file_offset)
  std::string bin_nopie = tmpdir + "/fixture_nopie";
  run_cmd("g++ -no-pie -DBUILD_MAIN -g -gdwarf-5 -O2 " + src + " -o " + bin_nopie);
  verify_parsed_offsets(bin_nopie, /*expect_stack_param=*/false);
  std::cout << "  [PASS] Test 3: non-PIE ELF vaddr_to_file_offset conversion" << std::endl;

  // Test 4: Missing member / missing param returns error cleanly without aborting
  {
    DwarfParser::probes_t bad_probes = {
        {"Worker::probe_target", {{"p", "does_not_exist"}}}};
    DwarfParser dp(bad_probes, {"fixture.cc"});
    assert(dp.add_module(so_o2));
    assert(dp.parse() != 0);
    std::cout << "  [PASS] Test 4: missing member returns parse error cleanly" << std::endl;
  }

  // Test 5: Stripped binary without debuginfo returns error cleanly
  {
    std::string stripped = tmpdir + "/libfixture_stripped.so";
    run_cmd("cp " + so_o2 + " " + stripped + " && strip -g " + stripped);
    DwarfParser::probes_t probes = {{"Worker::probe_target", {{"p", "value"}}}};
    DwarfParser dp(probes, {"fixture.cc"});
    assert(dp.add_module(stripped));
    assert(dp.parse() != 0);
    std::cout << "  [PASS] Test 5: stripped binary without DWARF fails cleanly" << std::endl;
  }

  // Test 6: Non-existent module path fails cleanly in add_module()
  {
    DwarfParser::probes_t probes = {{"Worker::probe_target", {{"p", "value"}}}};
    DwarfParser dp(probes, {"fixture.cc"});
    assert(!dp.add_module(tmpdir + "/no_such_file.so"));
    assert(dp.parse() != 0);
    std::cout << "  [PASS] Test 6: nonexistent module returns false cleanly" << std::endl;
  }

  // Test 7: Union bitfield member is rejected cleanly in both DWARF v4 and v5
  {
    DwarfParser::probes_t bf_probes = {
        {"Worker::probe_target", {{"p", "u", "low_bits"}}}};
    DwarfParser dp4(bf_probes, {"fixture.cc"});
    assert(dp4.add_module(so_o0));
    assert(dp4.parse() != 0);
    DwarfParser dp5(bf_probes, {"fixture.cc"});
    assert(dp5.add_module(so_o2));
    assert(dp5.parse() != 0);
    std::cout << "  [PASS] Test 7: union bitfield rejected in DWARF v4 and v5" << std::endl;
  }

  // Test 8: Nested anonymous aggregate member in derived class hides base member
  {
    DwarfParser::probes_t shadow_probes = {
        {"Worker::probe_shadow", {{"s", "shadowed"}}}};
    DwarfParser dp(shadow_probes, {"fixture.cc"});
    dp.request_member_offset("ShadowDerived", {"shadowed"});
    assert(dp.add_module(so_o2));
    assert(dp.parse() == 0);
    const auto &vfs = dp.mod_func2vf[get_basename(so_o2)]["Worker::probe_shadow"];
    assert(vfs.size() == 1);
    assert(vfs[0].fields.size() == 2);
    // ShadowBase::shadowed is at +0, pad is at +8, hiding anonymous union is at +16.
    assert(vfs[0].fields[1].offset == 16);
    assert(dp.get_member_offset(so_o2, "ShadowDerived", {"shadowed"}) == 16);
    std::cout << "  [PASS] Test 8: anonymous aggregate member hides inherited base member" << std::endl;
  }

  // Test 9: Mixed stripped + valid DWARF modules succeed in non-strict mode
  // (live tracing) and fail in strict mode (-j JSON export)
  {
    std::string stripped = tmpdir + "/libfixture_stripped_mixed.so";
    run_cmd("cp " + so_o2 + " " + stripped + " && strip -g " + stripped);
    DwarfParser::probes_t probes = {{"Worker::probe_target", {{"p", "value"}}}};

    DwarfParser dp_live(probes, {"fixture.cc"});
    assert(dp_live.add_module(stripped));
    assert(dp_live.add_module(so_o2));
    assert(dp_live.parse(/*require_all_modules=*/false) == 0);
    assert(dp_live.mod_func2pc[get_basename(so_o2)]["Worker::probe_target"] != 0);

    DwarfParser dp_strict(probes, {"fixture.cc"});
    assert(dp_strict.add_module(stripped));
    assert(dp_strict.add_module(so_o2));
    assert(dp_strict.parse(/*require_all_modules=*/true) != 0);
    std::cout << "  [PASS] Test 9: mixed stripped + valid modules (live vs strict export)" << std::endl;
  }

  run_cmd("rm -rf " + tmpdir);
  std::cout << "ALL 9 DWARF PARSER UNIT TESTS PASSED SUCCESSFULLY!" << std::endl;
  return 0;
}
