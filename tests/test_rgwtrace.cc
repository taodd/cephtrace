#include <cassert>
#include <cstdint>
#include <iostream>
#include <linux/types.h>
#include <string>

#include "rgwtrace_stages.h"

namespace {

constexpr uint64_t US = 1000ULL;

rgw_op_v make_event() {
  return rgw_op_v{};
}

uint64_t sum_stages(const RgwStageLatencies &s) {
  return s.sched_us + s.auth_us + s.perm_us + s.data_us + s.exec_us + s.resp_us;
}

void assert_no_underflow(const RgwStageLatencies &s) {
  constexpr uint64_t MAX_REASONABLE_US = 1000000000ULL;
  assert(s.sched_us < MAX_REASONABLE_US);
  assert(s.auth_us < MAX_REASONABLE_US);
  assert(s.perm_us < MAX_REASONABLE_US);
  assert(s.data_us < MAX_REASONABLE_US);
  assert(s.exec_us < MAX_REASONABLE_US);
  assert(s.resp_us < MAX_REASONABLE_US);
  assert(s.total_us < MAX_REASONABLE_US);
}

void test_format_rgw_op_name() {
  std::cout << "Running unit tests for format_rgw_op_name..." << std::endl;

  assert(format_rgw_op_name("21RGWPutObj_ObjStore_S3") == "PutObj");
  assert(format_rgw_op_name("21RGWGetObj_ObjStore_S3") == "GetObj");
  assert(format_rgw_op_name("24RGWGetObj_ObjStore_SWIFT") == "GetObj");
  assert(format_rgw_op_name("19RGWStatObj_ObjStore") == "StatObj");
  assert(format_rgw_op_name("_ZN3rgw25RGWListBucket_ObjStore_S3E") == "ListBucket");
  assert(format_rgw_op_name("rgw::RGWListBucket_ObjStore_S3") == "ListBucket");
  assert(format_rgw_op_name("RGWCreateBucket") == "CreateBucket");
  assert(format_rgw_op_name("RGW_DeleteObj") == "DeleteObj");
  assert(format_rgw_op_name("") == "-");
  assert(format_rgw_op_name(nullptr) == "-");

  std::cout << "  [PASS] format_rgw_op_name" << std::endl;
}

void test_format_rgw_target() {
  std::cout << "Running unit tests for format_rgw_target..." << std::endl;

  assert(format_rgw_target("bkt", "/bkt/path/to/obj") == "bkt/path/to/obj");
  assert(format_rgw_target("bkt", "/bkt/obj") == "bkt/obj");
  assert(format_rgw_target("bkt", "/swift/v1/AUTH_abc/bkt/obj") == "bkt/obj");
  assert(format_rgw_target("bkt", "/bkt") == "bkt");
  assert(format_rgw_target("bkt", "/bkt/") == "bkt");
  assert(format_rgw_target("bkt", "/path/to/obj") == "bkt/path/to/obj");
  assert(format_rgw_target("bkt", "/") == "bkt");
  assert(format_rgw_target("", "/") == "/");
  assert(format_rgw_target("", "") == "-");

  // Control and whitespace sanitization.
  std::string sanitized_bkt = format_rgw_target("my\nbkt", "/my\nbkt/a b\tc\x7f");
  assert(sanitized_bkt.find('\n') == std::string::npos);
  assert(sanitized_bkt.find(' ') == std::string::npos);
  assert(sanitized_bkt.find('\t') == std::string::npos);
  assert(sanitized_bkt.find('\x7f') == std::string::npos);
  for (unsigned char c : sanitized_bkt) {
    assert(c > 0x20 && c < 0x7f);
  }

  std::string sanitized_uri = format_rgw_target("", "/path with\r\nctrl\x01");
  for (unsigned char c : sanitized_uri) {
    assert(c > 0x20 && c < 0x7f);
  }

  std::cout << "  [PASS] format_rgw_target" << std::endl;
}

void test_compute_rgw_stage_latencies() {
  std::cout << "Running unit tests for compute_rgw_stage_latencies..." << std::endl;

  // 1. Metadata op (CreateBucket / ListBucket): data_us == 0, exec_us == header - exec.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 110 * US;
    ev.perm_stamp   = 130 * US;
    ev.exec_stamp   = 150 * US;
    ev.header_stamp = 210 * US;
    ev.log_stamp    = 220 * US;
    ev.finish_stamp = 240 * US;

    auto s1 = compute_rgw_stage_latencies(ev, "CreateBucket", 200);
    assert(s1.sched_us == 10);
    assert(s1.auth_us == 20);
    assert(s1.perm_us == 20);
    assert(s1.data_us == 0);
    assert(s1.exec_us == 60);
    assert(s1.resp_us == 30);
    assert(s1.total_us == 140);
    assert(sum_stages(s1) == s1.total_us);

    auto s2 = compute_rgw_stage_latencies(ev, "ListBucket", 200);
    assert(s2.data_us == 0);
    assert(s2.exec_us == 60);
    assert(sum_stages(s2) == s2.total_us);
    std::cout << "  [PASS] Test 1: Metadata op" << std::endl;
  }

  // 2. Data PUT with commit: data_us == commit - exec, exec_us == header - commit.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 105 * US;
    ev.perm_stamp   = 120 * US;
    ev.exec_stamp   = 130 * US;
    ev.commit_stamp = 280 * US;
    ev.header_stamp = 330 * US;
    ev.log_stamp    = 340 * US;
    ev.finish_stamp = 350 * US;

    auto s = compute_rgw_stage_latencies(ev, "PutObj", 200);
    assert(s.sched_us == 5);
    assert(s.auth_us == 15);
    assert(s.perm_us == 10);
    assert(s.data_us == 150);
    assert(s.exec_us == 50);
    assert(s.resp_us == 20);
    assert(s.total_us == 250);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 2: Data PUT with commit" << std::endl;
  }

  // 3. Data PUT aborted mid-upload (commit_stamp == 0): data_us == header - exec, exec_us == 0.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 110 * US;
    ev.perm_stamp   = 125 * US;
    ev.exec_stamp   = 140 * US;
    ev.commit_stamp = 0;
    ev.header_stamp = 290 * US;
    ev.finish_stamp = 310 * US;

    auto s = compute_rgw_stage_latencies(ev, "PutObj", 400);
    assert(s.sched_us == 10);
    assert(s.auth_us == 15);
    assert(s.perm_us == 15);
    assert(s.data_us == 150);
    assert(s.exec_us == 0);
    assert(s.resp_us == 20);
    assert(s.total_us == 210);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 3: Data PUT aborted mid-upload" << std::endl;
  }

  // 4. Data GET 200: exec_us == header - exec, data_us == log - header.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 110 * US;
    ev.perm_stamp   = 120 * US;
    ev.exec_stamp   = 135 * US;
    ev.header_stamp = 185 * US;
    ev.log_stamp    = 305 * US;
    ev.finish_stamp = 320 * US;

    auto s = compute_rgw_stage_latencies(ev, "GetObj", 200);
    assert(s.sched_us == 10);
    assert(s.auth_us == 10);
    assert(s.perm_us == 15);
    assert(s.exec_us == 50);
    assert(s.data_us == 120);
    assert(s.resp_us == 15);
    assert(s.total_us == 220);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 4: Data GET 200" << std::endl;
  }

  // 5. Data GET 404: data_us == 0, exec_us == header - exec.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 108 * US;
    ev.perm_stamp   = 120 * US;
    ev.exec_stamp   = 130 * US;
    ev.header_stamp = 170 * US;
    ev.log_stamp    = 180 * US;
    ev.finish_stamp = 190 * US;

    auto s = compute_rgw_stage_latencies(ev, "GetObj", 404);
    assert(s.data_us == 0);
    assert(s.exec_us == 40);
    assert(s.resp_us == 20);
    assert(s.total_us == 90);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 5: Data GET 404" << std::endl;
  }

  // 6. StatObj / HEAD 200: data_us == 0, exec_us == header - exec.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 105 * US;
    ev.perm_stamp   = 115 * US;
    ev.exec_stamp   = 125 * US;
    ev.header_stamp = 165 * US;
    ev.log_stamp    = 175 * US;
    ev.finish_stamp = 185 * US;

    auto s = compute_rgw_stage_latencies(ev, "StatObj", 200);
    assert(s.data_us == 0);
    assert(s.exec_us == 40);
    assert(s.resp_us == 20);
    assert(s.total_us == 85);
    assert(sum_stages(s) == s.total_us);

    auto sh = compute_rgw_stage_latencies(ev, "GetObj", 200, "HEAD");
    assert(sh.data_us == 0);
    assert(sh.exec_us == 40);
    assert(sh.resp_us == 20);
    assert(sh.total_us == 85);
    assert(sum_stages(sh) == sh.total_us);
    std::cout << "  [PASS] Test 6: StatObj / HEAD 200" << std::endl;
  }

  // 7. Early 403 auth failure: perm_us == exec_us == data_us == 0,
  //    auth_us == header - auth, resp_us == finish - header.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 112 * US;
    ev.perm_stamp   = 0;
    ev.exec_stamp   = 0;
    ev.header_stamp = 152 * US;
    ev.finish_stamp = 172 * US;

    auto s = compute_rgw_stage_latencies(ev, "PutObj", 403);
    assert(s.sched_us == 12);
    assert(s.auth_us == 40);
    assert(s.perm_us == 0);
    assert(s.exec_us == 0);
    assert(s.data_us == 0);
    assert(s.resp_us == 20);
    assert(s.total_us == 72);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 7: Early 403 auth failure" << std::endl;
  }

  // 8. Unauthenticated op without Strategy::apply: auth_us == 0, sched_us == perm - start.
  {
    rgw_op_v ev = make_event();
    ev.start_stamp  = 100 * US;
    ev.auth_stamp   = 0;
    ev.perm_stamp   = 130 * US;
    ev.exec_stamp   = 145 * US;
    ev.header_stamp = 195 * US;
    ev.finish_stamp = 210 * US;

    auto s = compute_rgw_stage_latencies(ev, "GetObj", 200);
    assert(s.auth_us == 0);
    assert(s.sched_us == 30);
    assert(s.perm_us == 15);
    assert(s.exec_us == 50);
    assert(s.data_us == 15);
    assert(s.resp_us == 0);
    assert(s.total_us == 110);
    assert(sum_stages(s) == s.total_us);
    std::cout << "  [PASS] Test 8: Unauthenticated op" << std::endl;
  }

  // 9. Out-of-order and zero timestamp underflow immunity.
  {
    // All zeros.
    rgw_op_v zero_ev = make_event();
    auto sz = compute_rgw_stage_latencies(zero_ev, "PutObj", 200);
    assert_no_underflow(sz);
    assert(sz.total_us == 0);
    assert(sum_stages(sz) == sz.total_us);

    // Finish before start.
    rgw_op_v rev_ev = make_event();
    rev_ev.start_stamp  = 500 * US;
    rev_ev.finish_stamp = 100 * US;
    auto sr = compute_rgw_stage_latencies(rev_ev, "GetObj", 200);
    assert_no_underflow(sr);
    assert(sr.total_us == 0);
    assert(sum_stages(sr) == sr.total_us);

    // Mixed out-of-order intermediate timestamps.
    rgw_op_v ooo_ev = make_event();
    ooo_ev.start_stamp  = 100 * US;
    ooo_ev.auth_stamp   = 50 * US;
    ooo_ev.perm_stamp   = 300 * US;
    ooo_ev.exec_stamp   = 200 * US;
    ooo_ev.commit_stamp = 150 * US;
    ooo_ev.header_stamp = 450 * US;
    ooo_ev.log_stamp    = 400 * US;
    ooo_ev.finish_stamp = 600 * US;
    auto so = compute_rgw_stage_latencies(ooo_ev, "PutObj", 200);
    assert_no_underflow(so);
    assert(so.total_us == 500);
    assert(sum_stages(so) == so.total_us);

    std::cout << "  [PASS] Test 9: Underflow immunity" << std::endl;
  }
}

void test_rgw_bg_gc() {
  std::cout << "Running unit tests for rgw bg gc formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_GC)) == "gc");
  assert(std::string(rgw_bg_activity_name(999)) == "unknown");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_GC;
  ev.shard_id = 7;
  assert(format_rgw_bg_target(ev) == "gc.7");
  ev.shard_id = -1;
  assert(format_rgw_bg_target(ev) == "gc");
  std::cout << "  [PASS] rgw bg gc formatting" << std::endl;
}

void test_rgw_bg_lc() {
  std::cout << "Running unit tests for rgw bg lc formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_LC)) == "lc");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_LC;
  std::snprintf(ev.target, sizeof(ev.target), ":my-bkt:marker123");
  assert(format_rgw_bg_target(ev) == "my-bkt");

  std::snprintf(ev.target, sizeof(ev.target), "ten:my-bkt:marker123");
  assert(format_rgw_bg_target(ev) == "ten/my-bkt");

  std::snprintf(ev.target, sizeof(ev.target), "plain-bucket");
  assert(format_rgw_bg_target(ev) == "plain-bucket");
  std::cout << "  [PASS] rgw bg lc formatting" << std::endl;
}

void test_rgw_bg_reshard() {
  std::cout << "Running unit tests for rgw bg reshard formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_RESHARD)) == "reshard");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_RESHARD;
  std::snprintf(ev.target, sizeof(ev.target), "reshard-bkt");
  ev.shard_id = 1;
  ev.count = 11;
  assert(format_rgw_bg_target(ev) == "reshard-bkt (1->11 shards)");

  ev.shard_id = 0;
  assert(format_rgw_bg_target(ev) == "reshard-bkt");
  std::cout << "  [PASS] rgw bg reshard formatting" << std::endl;
}

void test_rgw_bg_objexp() {
  std::cout << "Running unit tests for rgw bg objexp formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_OBJEXP)) == "objexp");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_OBJEXP;
  std::snprintf(ev.target, sizeof(ev.target), "exp-bkt");
  std::snprintf(ev.subtarget, sizeof(ev.subtarget), "timed.txt");
  assert(format_rgw_bg_target(ev) == "exp-bkt/timed.txt");
  std::cout << "  [PASS] rgw bg objexp formatting" << std::endl;
}

void test_rgw_bg_quota() {
  std::cout << "Running unit tests for rgw bg quota formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_QUOTA)) == "quota");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_QUOTA;
  std::snprintf(ev.target, sizeof(ev.target), "quota-bkt");
  assert(format_rgw_bg_target(ev) == "quota-bkt");
  std::cout << "  [PASS] rgw bg quota formatting" << std::endl;
}

void test_rgw_bg_usage() {
  std::cout << "Running unit tests for rgw bg usage formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_USAGE)) == "usage");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_USAGE;
  assert(format_rgw_bg_target(ev) == "usage_log");
  std::snprintf(ev.target, sizeof(ev.target), "usage.1");
  assert(format_rgw_bg_target(ev) == "usage.1");
  std::cout << "  [PASS] rgw bg usage formatting" << std::endl;
}

void test_rgw_bg_notify() {
  std::cout << "Running unit tests for rgw bg notify formatting..." << std::endl;
  assert(std::string(rgw_bg_activity_name(RGW_BG_NOTIFY)) == "notify");

  rgw_bg_v ev = {};
  ev.bg_type = RGW_BG_NOTIFY;
  std::snprintf(ev.target, sizeof(ev.target), "arn:aws:sns:default::t1");
  std::snprintf(ev.subtarget, sizeof(ev.subtarget), "http://127.0.0.1:19090");
  assert(format_rgw_bg_target(ev) == "arn:aws:sns:default::t1 -> http://127.0.0.1:19090");
  std::cout << "  [PASS] rgw bg notify formatting" << std::endl;
}

}  // namespace

int main() {
  test_format_rgw_op_name();
  test_format_rgw_target();
  test_compute_rgw_stage_latencies();
  test_rgw_bg_gc();
  test_rgw_bg_lc();
  test_rgw_bg_reshard();
  test_rgw_bg_objexp();
  test_rgw_bg_quota();
  test_rgw_bg_usage();
  test_rgw_bg_notify();
  std::cout << "ALL RGWTRACE UNIT TESTS PASSED SUCCESSFULLY!" << std::endl;
  return 0;
}
