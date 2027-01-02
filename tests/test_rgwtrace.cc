#include <cassert>
#include <cstdint>
#include <iostream>
#include <linux/types.h>
#include <string>

#include "rgwtrace_reshard.h"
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
  assert(format_rgw_op_name("27RGWListBucket_ObjStore_S3v2") == "ListBucket");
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

void test_reshard_tracker() {
  std::cout << "Running unit tests for ReshardTracker..." << std::endl;

  // 1. OID shard parsing & keys-per-shard formatting.
  assert(parse_reshard_oid_shard(".dir.id.1.0", 11) == 0);
  assert(parse_reshard_oid_shard(".dir.id.1.10", 11) == 10);
  assert(parse_reshard_oid_shard(".dir.id.1.25", 11) == -1);
  assert(parse_reshard_oid_shard(".dir.id.1", 1) == 0);
  assert(parse_reshard_oid_shard(".dir.id.1.0", 1) == 0);
  assert(parse_reshard_oid_shard(".dir.id.2.7", 0) == 7);
  assert(extract_reshard_oid_base(".dir.id.2.7", 11) == ".dir.id.2");
  assert(format_keys_per_shard({{0, 120}}) == "120(1 shard)");
  assert(format_keys_per_shard({{0, 90}, {1, 100}, {2, 110}}) ==
         "min:90/avg:100/max:110(3 shards)");

  constexpr uint64_t MS = 1000000ULL;
  constexpr uint64_t SEC = 1000000000ULL;

  // 2. Full two-phase (logrecord -> blocking -> commit -> done) lifecycle with
  //    blocked client ops and per-shard key counts.
  {
    ReshardTracker tracker;
    uint64_t t = 10 * SEC;

    rgw_reshard_v q = {};
    q.pid = 100;
    q.tid = 200;
    q.ev_type = RGW_RESHARD_EV_QUEUED;
    q.old_shards = 2;
    q.new_shards = 11;
    q.count = 2400;
    q.stamp_ns = t;
    std::snprintf(q.bucket, sizeof(q.bucket), "photos");
    auto out = tracker.handle_event(q);
    assert(out.size() == 1);
    assert(out[0].event == "queued");
    assert(out[0].line.find("shards=2->11") != std::string::npos);
    assert(out[0].line.find("est_objs=2400") != std::string::npos);
    assert(out[0].line.find("est_keys_per_shard=1200") != std::string::npos);

    t += 500 * MS;
    rgw_reshard_v st = {};
    st.pid = 100;
    st.tid = 300;
    st.ev_type = RGW_RESHARD_EV_START;
    st.old_shards = 2;
    st.new_shards = 11;
    st.stamp_ns = t;
    std::snprintf(st.bucket, sizeof(st.bucket), "photos");
    out = tracker.handle_event(st);
    assert(out.size() == 1 && out[0].event == "start");
    assert(tracker.active_session_count() == 1);

    t += 20 * MS;
    rgw_reshard_v ph1 = {};
    ph1.pid = 100;
    ph1.tid = 300;
    ph1.ev_type = RGW_RESHARD_EV_PHASE;
    ph1.phase = RGW_RESHARD_PHASE_LOGRECORD;
    ph1.old_shards = 2;
    ph1.new_shards = 11;
    ph1.stamp_ns = t;
    std::snprintf(ph1.bucket, sizeof(ph1.bucket), "photos");
    out = tracker.handle_event(ph1);
    assert(out.size() == 1);
    assert(out[0].line.find("phase=logrecord(non-blocking)") != std::string::npos);

    // Shard 0: 1000 (truncated) + 250 (done) = 1250 keys
    t += 400 * MS;
    rgw_reshard_v b0a = {};
    b0a.pid = 100;
    b0a.tid = 300;
    b0a.ev_type = RGW_RESHARD_EV_BATCH;
    b0a.phase = RGW_RESHARD_PHASE_LOGRECORD;
    b0a.old_shards = 2;
    b0a.new_shards = 11;
    b0a.count = 1000;
    b0a.flags = RGW_RESHARD_FLAG_TRUNCATED;
    b0a.duration_ns = 15 * MS;
    b0a.stamp_ns = t;
    std::snprintf(b0a.bucket, sizeof(b0a.bucket), "photos");
    std::snprintf(b0a.detail, sizeof(b0a.detail), ".dir.abc.0");
    out = tracker.handle_event(b0a);
    assert(out.empty());

    t += 400 * MS;
    rgw_reshard_v b0b = b0a;
    b0b.count = 250;
    b0b.flags = 0;
    b0b.stamp_ns = t;
    out = tracker.handle_event(b0b);
    assert(out.empty());

    // Shard 1: 1150 (done)
    t += 400 * MS;
    rgw_reshard_v b1 = b0b;
    b1.count = 1150;
    b1.stamp_ns = t;
    std::snprintf(b1.detail, sizeof(b1.detail), ".dir.abc.1");
    out = tracker.handle_event(b1);
    assert(out.empty());

    // Periodic progress tick (> 1s since phase start)
    out = tracker.tick(t);
    assert(out.size() == 1 && out[0].event == "progress");
    assert(out[0].line.find("state=progressing") != std::string::npos);
    assert(out[0].line.find("shards_done=2/2") != std::string::npos);
    assert(out[0].line.find("copied=2400") != std::string::npos);
    assert(out[0].line.find("keys_per_shard=min:1150/avg:1200/max:1250(2 shards)") !=
           std::string::npos);

    // Transition to blocking phase
    t += 100 * MS;
    rgw_reshard_v ph2 = ph1;
    ph2.phase = RGW_RESHARD_PHASE_BLOCKING;
    ph2.stamp_ns = t;
    out = tracker.handle_event(ph2);
    assert(out.size() == 1);
    assert(out[0].line.find("phase=blocking") != std::string::npos);
    assert(out[0].line.find("inv_keys=2400") != std::string::npos);

    // Client op blocked on shard 1
    t += 100 * MS;
    rgw_reshard_v blk = {};
    blk.pid = 100;
    blk.tid = 401;
    blk.ev_type = RGW_RESHARD_EV_CLIENT_BLOCKED;
    blk.shard_id = 1;
    blk.retries = 1;
    blk.op_cookie = 0xdeadbeefULL;
    blk.stamp_ns = t;
    std::snprintf(blk.bucket, sizeof(blk.bucket), "photos");
    std::snprintf(blk.detail, sizeof(blk.detail), "img-1.jpg");
    std::snprintf(blk.op_name, sizeof(blk.op_name), "21RGWPutObj_ObjStore_S3");
    out = tracker.handle_event(blk);
    assert(out.size() == 1 && out[0].event == "client_blocked");
    assert(out[0].line.find("op=PutObj") != std::string::npos);
    assert(out[0].line.find("blocked_now=1") != std::string::npos);
    assert(tracker.blocked_client_count() == 1);

    // Incremental batch
    t += 200 * MS;
    rgw_reshard_v inc = b1;
    inc.phase = RGW_RESHARD_PHASE_BLOCKING;
    inc.count = 12;
    inc.stamp_ns = t;
    out = tracker.handle_event(inc);
    assert(out.empty());

    // Commit phase
    t += 100 * MS;
    rgw_reshard_v ph3 = ph2;
    ph3.phase = RGW_RESHARD_PHASE_COMMIT;
    ph3.stamp_ns = t;
    out = tracker.handle_event(ph3);
    assert(out.size() == 1);
    assert(out[0].line.find("phase=commit") != std::string::npos);
    assert(out[0].line.find("inc_keys=12") != std::string::npos);
    assert(out[0].line.find("blocked_now=1") != std::string::npos);

    // Done
    t += 80 * MS;
    rgw_reshard_v dn = {};
    dn.pid = 100;
    dn.tid = 300;
    dn.ev_type = RGW_RESHARD_EV_DONE;
    dn.ret = 0;
    dn.old_shards = 2;
    dn.new_shards = 11;
    dn.flags = RGW_RESHARD_FLAG_DO_ENTERED;
    dn.stamp_ns = t;
    dn.duration_ns = t - st.stamp_ns;
    std::snprintf(dn.bucket, sizeof(dn.bucket), "photos");
    out = tracker.handle_event(dn);
    assert(out.size() == 1 && out[0].event == "done");
    assert(out[0].line.find("total_keys=2412(inv=2400,inc=12)") != std::string::npos);
    assert(out[0].line.find("blocked_ops=1") != std::string::npos);
    assert(tracker.active_session_count() == 0);

    // Client unblocks
    t += 4600 * MS;
    rgw_reshard_v unblk = blk;
    unblk.ev_type = RGW_RESHARD_EV_CLIENT_UNBLOCKED;
    unblk.stamp_ns = t;
    unblk.duration_ns = t - blk.stamp_ns;
    out = tracker.handle_event(unblk);
    assert(out.size() == 1 && out[0].event == "client_unblocked");
    assert(out[0].line.find("wait_ms=4980") != std::string::npos);
    assert(out[0].line.find("blocked_now=0") != std::string::npos);
    assert(tracker.blocked_client_count() == 0);
  }

  // 3. Stall detection & recovery + mid-reshard attach + snapshot.
  {
    ReshardTracker tracker;
    uint64_t t = 50 * SEC;

    // Mid-reshard batch without prior start
    rgw_reshard_v b = {};
    b.pid = 200;
    b.tid = 201;
    b.ev_type = RGW_RESHARD_EV_BATCH;
    b.phase = RGW_RESHARD_PHASE_BLOCKING;
    b.old_shards = 11;
    b.new_shards = 29;
    b.count = 500;
    b.flags = RGW_RESHARD_FLAG_TRUNCATED | RGW_RESHARD_FLAG_MID_ATTACH;
    b.stamp_ns = t;
    std::snprintf(b.detail, sizeof(b.detail), ".dir.bktid.3");
    auto out = tracker.handle_event(b);
    assert(out.size() == 1 && out[0].event == "active_mid_reshard");

    // Advance 2 seconds with no batches -> waiting (not falsely progressing)
    t += 2 * SEC;
    out = tracker.tick(t);
    assert(out.size() == 1 && out[0].event == "progress");
    assert(out[0].line.find("state=waiting(no_progress=2.0s)") !=
           std::string::npos);

    // Advance 4 more seconds (6s total without progress) -> STALLED!
    t += 4 * SEC;
    out = tracker.tick(t);
    assert(out.size() == 1 && out[0].event == "progress");
    assert(out[0].line.find("state=STALLED(no_progress=6.0s)") !=
           std::string::npos);

    // New batch arrives -> resumed!
    t += 500 * MS;
    b.stamp_ns = t;
    b.count = 500;
    b.flags = RGW_RESHARD_FLAG_MID_ATTACH;
    out = tracker.handle_event(b);
    assert(out.size() == 1 && out[0].event == "progress");
    assert(out[0].line.find("state=resumed") != std::string::npos);

    // Snapshot on exit while still active
    out = tracker.flush_snapshot(t + 100 * MS);
    assert(out.size() == 1 && out[0].event == "snapshot");
  }

  // 4. Skipped & lock_busy outcomes.
  {
    ReshardTracker tracker;
    rgw_reshard_v st = {};
    st.pid = 300;
    st.tid = 301;
    st.ev_type = RGW_RESHARD_EV_START;
    st.old_shards = 11;
    st.new_shards = 1;
    st.stamp_ns = 100 * SEC;
    std::snprintf(st.bucket, sizeof(st.bucket), "quiet-bkt");
    tracker.handle_event(st);

    rgw_reshard_v dn = st;
    dn.ev_type = RGW_RESHARD_EV_DONE;
    dn.ret = 0;
    dn.stamp_ns = 100 * SEC + 5 * MS;
    dn.duration_ns = 5 * MS;
    auto out = tracker.handle_event(dn);
    assert(out.size() == 1 && out[0].event == "skipped");

    tracker.handle_event(st);
    dn.ret = -16;
    out = tracker.handle_event(dn);
    assert(out.size() == 1 && out[0].event == "lock_busy");
  }

  std::cout << "  [PASS] ReshardTracker" << std::endl;
}

void test_rgw_rados_and_stalls() {
  std::cout << "Running unit tests for RADOS op formatting and inline stalls..."
            << std::endl;

  // Timezone-independent local noon epoch offset so boot_ns maps cleanly to
  // 12:00:SS.mmm in any local timezone.
  struct tm noon_tm {};
  noon_tm.tm_year = 2026 - 1900;
  noon_tm.tm_mon = 0;
  noon_tm.tm_mday = 15;
  noon_tm.tm_hour = 12;
  noon_tm.tm_min = 0;
  noon_tm.tm_sec = 0;
  noon_tm.tm_isdst = -1;
  time_t noon_sec = mktime(&noon_tm);
  int64_t rt_off = static_cast<int64_t>(noon_sec) * 1000000000LL;
  constexpr uint64_t MS = 1000000ULL;

  // 1. RADOS write with extent and sent timestamp.
  {
    rgw_rados_op_v rop = {};
    rop.rgw_req_id = 42;
    rop.resends = 0;
    rop.rados.tid = 1001;
    rop.rados.m_pool = 6;
    rop.rados.m_seed = 0x1a;
    rop.rados.target_osd = 1;
    rop.rados.acting[0] = 1;
    rop.rados.acting[1] = 0;
    rop.rados.acting[2] = 2;
    rop.rados.acting[3] = -1;
    rop.rados.rw = CEPH_OSD_FLAG_WRITE;
    rop.rados.sent_stamp = 1234 * MS;
    rop.rados.finish_stamp = 1234 * MS + 1450 * US;
    rop.rados.offset = 0;
    rop.rados.length = 4096;
    rop.rados.ops_size = 2;
    rop.rados.ops[0] = CEPH_OSD_OP_CREATE;
    rop.rados.ops[1] = CEPH_OSD_OP_WRITEFULL;
    std::snprintf(rop.rados.object_name, sizeof(rop.rados.object_name),
                  "abc.1_myobj");

    std::string line = format_rgw_rados_op_line(rop, rt_off);
    assert(line ==
           "  rados sent 12:00:01.234 tid 1001 pg 6.1a osd 1 acting [1,0,2] W "
           "size 4096 lat 1450 object abc.1_myobj ops [create writefull][0, 4096]");
  }

  // 2. RADOS cls call with resend and sent timestamp.
  {
    rgw_rados_op_v rop = {};
    rop.rgw_req_id = 42;
    rop.resends = 2;
    rop.first_resend_stamp = 2100 * MS;
    rop.rados.tid = 1002;
    rop.rados.m_pool = 5;
    rop.rados.m_seed = 0x3f;
    rop.rados.target_osd = 2;
    rop.rados.acting[0] = 2;
    rop.rados.acting[1] = 1;
    rop.rados.acting[2] = -1;
    rop.rados.rw = CEPH_OSD_FLAG_WRITE;
    rop.rados.sent_stamp = 2005 * MS;
    rop.rados.finish_stamp = 2069 * MS;
    rop.rados.ops_size = 1;
    rop.rados.ops[0] = CEPH_OSD_OP_CALL;
    std::snprintf(rop.rados.cls_ops[0].cls_name,
                  sizeof(rop.rados.cls_ops[0].cls_name), "rgw");
    std::snprintf(rop.rados.cls_ops[0].method_name,
                  sizeof(rop.rados.cls_ops[0].method_name),
                  "bucket_prepare_op");
    std::snprintf(rop.rados.object_name, sizeof(rop.rados.object_name),
                  ".dir.abc.1.0");

    std::string line = format_rgw_rados_op_line(rop, rt_off);
    assert(line ==
           "  rados sent 12:00:02.005 tid 1002 pg 5.3f osd 2 acting [2,1] W "
           "size 0 lat 64000 resends 2 object .dir.abc.1.0 "
           "ops [call(rgw.bucket_prepare_op)]");
  }

  // 3. Normal fast op -> no stalls.
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = -1;
    RgwStageLatencies lat = {30, 200, 150, 1200, 500, 80, 2160};
    assert(format_rgw_op_stalls(ev, lat, "PutObj", 200, {}, true, rt_off).empty());
  }

  // 4. Reshard-blocked op with start timestamp.
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = 12;
    ev.reshard_block_start = 5100 * MS;
    ev.reshard_block_ns = 5014000000ULL;
    ev.reshard_waits = 1;
    ev.reshard_block_retries = 2;
    RgwStageLatencies lat = {40, 180, 120, 5018000, 900, 90, 5019330};
    std::string s =
        format_rgw_op_stalls(ev, lat, "PutObj", 200, {}, true, rt_off);
    assert(s == "[reshard_block:5014ms@12:00:05.100(shard=12,waits=1,retries=2)]");
  }

  // 5. Slow RADOS op + resend (distinct first-sent vs first-resend timestamps).
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = -1;
    rgw_rados_op_v rop = {};
    rop.resends = 1;
    rop.first_resend_stamp = 3250 * MS;
    rop.rados.m_pool = 6;
    rop.rados.m_seed = 0x1a;
    rop.rados.target_osd = 1;
    rop.rados.sent_stamp = 3100 * MS;
    rop.rados.finish_stamp = 3511 * MS;
    rop.rados.ops_size = 2;
    rop.rados.ops[0] = CEPH_OSD_OP_CREATE;
    rop.rados.ops[1] = CEPH_OSD_OP_WRITEFULL;

    RgwStageLatencies lat = {30, 190, 110, 413000, 500, 70, 413900};
    std::string s =
        format_rgw_op_stalls(ev, lat, "PutObj", 200, {rop}, true, rt_off);
    assert(s.find("rados_resend:1@12:00:03.250(osd.1,pg=6.1a,ops=[create,writefull])") !=
           std::string::npos);
    assert(s.find("rados_slow:411ms@12:00:03.100(osd.1,pg=6.1a,ops=[create,writefull])") !=
           std::string::npos);
    assert(s.find("client_io") == std::string::npos);
  }

  // 6. Rate limited + auth_slow + sched_wait timestamps.
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = -1;
    ev.ret = -2201;
    ev.start_stamp = 4000 * MS;
    ev.auth_stamp = 4025 * MS;
    ev.perm_stamp = 4085 * MS;
    ev.exec_stamp = 4086 * MS;
    ev.header_stamp = 4087 * MS;
    ev.finish_stamp = 4088 * MS;
    auto lat = compute_rgw_stage_latencies(ev, "GetObj", 503);
    std::string s =
        format_rgw_op_stalls(ev, lat, "GetObj", 503, {}, true, rt_off);
    assert(s ==
           "[rate_limited@12:00:04.086, auth_slow:60ms@12:00:04.025, "
           "sched_wait:25ms@12:00:04.000]");
  }

  // 7. Client-side slow I/O (PUT upload and GET download) + exec_wait timestamps.
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = -1;
    ev.start_stamp = 6000 * MS;
    ev.auth_stamp = 6001 * MS;
    ev.perm_stamp = 6002 * MS;
    ev.exec_stamp = 6003 * MS;
    ev.commit_stamp = 6253 * MS;  // 250 ms PUT data stage
    ev.header_stamp = 6433 * MS;  // 180 ms PUT exec/commit stage
    ev.finish_stamp = 6434 * MS;
    auto lat = compute_rgw_stage_latencies(ev, "PutObj", 200);

    rgw_rados_op_v rop = {};
    rop.rados.sent_stamp = 6010 * MS;
    rop.rados.finish_stamp = 6012 * MS;  // 2 ms RADOS op
    assert(format_rgw_op_stalls(ev, lat, "PutObj", 200, {rop}, true, rt_off) ==
           "[client_io:250ms@12:00:06.003, exec_wait:180ms@12:00:06.253]");
    assert(format_rgw_op_stalls(ev, lat, "PutObj", 200, {}, false, rt_off).empty());

    // GetObj download client_io starts at header_stamp.
    rgw_op_v gev = make_event();
    gev.reshard_block_shard = -1;
    gev.start_stamp = 7000 * MS;
    gev.auth_stamp = 7001 * MS;
    gev.perm_stamp = 7002 * MS;
    gev.exec_stamp = 7003 * MS;
    gev.header_stamp = 7005 * MS;
    gev.log_stamp = 7205 * MS;  // 200 ms GET data stage
    gev.finish_stamp = 7206 * MS;
    auto glat = compute_rgw_stage_latencies(gev, "GetObj", 200, "GET");
    assert(format_rgw_op_stalls(gev, glat, "GetObj", 200, {rop}, true, rt_off) ==
           "[client_io:200ms@12:00:07.005]");
  }

  // 8. bucket_index_slow vs rados_slow separation (individually and combined).
  {
    rgw_op_v ev = make_event();
    ev.reshard_block_shard = -1;
    rgw_rados_op_v idx_op = {};
    idx_op.rados.pid = 22003;
    idx_op.rados.tid = 5001;
    idx_op.rados.m_pool = 6;
    idx_op.rados.m_seed = 0x3;
    idx_op.rados.target_osd = 0;
    idx_op.rados.acting[0] = 0;
    idx_op.rados.acting[1] = 2;
    idx_op.rados.acting[2] = -1;
    idx_op.rados.rw = CEPH_OSD_FLAG_WRITE;
    idx_op.rados.sent_stamp = 8100 * MS;
    idx_op.rados.finish_stamp = 8292 * MS;  // 192 ms
    idx_op.rados.ops_size = 1;
    idx_op.rados.ops[0] = CEPH_OSD_OP_CALL;
    std::snprintf(idx_op.rados.cls_ops[0].cls_name,
                  sizeof(idx_op.rados.cls_ops[0].cls_name), "rgw");
    std::snprintf(idx_op.rados.cls_ops[0].method_name,
                  sizeof(idx_op.rados.cls_ops[0].method_name),
                  "bucket_prepare_op");
    std::snprintf(idx_op.rados.object_name, sizeof(idx_op.rados.object_name),
                  ".dir.abc.1.0");

    rgw_rados_op_v data_op = {};
    data_op.rados.m_pool = 7;
    data_op.rados.m_seed = 0x3;
    data_op.rados.target_osd = 0;
    data_op.rados.sent_stamp = 8300 * MS;
    data_op.rados.finish_stamp = 8446 * MS;  // 146 ms
    data_op.rados.ops_size = 1;
    data_op.rados.ops[0] = CEPH_OSD_OP_WRITEFULL;
    std::snprintf(data_op.rados.object_name, sizeof(data_op.rados.object_name),
                  "abc.1_obj");

    RgwStageLatencies lat = {30, 100, 100, 500, 340000, 100, 340830};
    // Index-only slow op -> bucket_index_slow, not generic rados_slow.
    std::string s_idx =
        format_rgw_op_stalls(ev, lat, "PutObj", 200, {idx_op}, true, rt_off);
    assert(s_idx ==
           "[bucket_index_slow:192ms@12:00:08.100(osd.0,pg=6.3,ops=[call(rgw.bucket_prepare_op)])]");

    // Both slow -> emits both bucket_index_slow and rados_slow.
    std::string s_both = format_rgw_op_stalls(
        ev, lat, "PutObj", 200, {idx_op, data_op}, true, rt_off);
    assert(s_both ==
           "[bucket_index_slow:192ms@12:00:08.100(osd.0,pg=6.3,ops=[call(rgw.bucket_prepare_op)]), "
           "rados_slow:146ms@12:00:08.300(osd.0,pg=7.3,ops=[writefull])]");

    // HotIndexShardTracker: single hot shard gets sharding/large-omap hint.
    HotIndexShardTracker tracker;
    assert(tracker.empty());
    for (int i = 0; i < 3; ++i) {
      tracker.record("bkt-large", idx_op);
    }
    tracker.record("bkt-large", data_op);  // non-.dir. ignored
    auto lines = tracker.format_summary();
    assert(lines.size() == 1);
    assert(lines[0] ==
           "hot_index object .dir.abc.1.0 pg 6.3 osd 0 bucket bkt-large "
           "slow_ops 3 avg_ms 192 max_ms 192 "
           "(1 shard seen -> check sharding/large-omap)");

    // Multi-shard bucket: 1 slow shard out of 2 seen.
    rgw_rados_op_v fast_sh = idx_op;
    fast_sh.rados.finish_stamp = fast_sh.rados.sent_stamp + 2 * MS;
    std::snprintf(fast_sh.rados.object_name, sizeof(fast_sh.rados.object_name),
                  ".dir.sharded.2.1");
    rgw_rados_op_v slow_sh = idx_op;
    std::snprintf(slow_sh.rados.object_name, sizeof(slow_sh.rados.object_name),
                  ".dir.sharded.2.0");
    tracker.record("bkt-sharded", fast_sh);
    tracker.record("bkt-sharded", slow_sh);
    lines = tracker.format_summary();
    assert(lines.size() == 2);
    assert(lines[1].find("bucket bkt-sharded slow_ops 1 avg_ms 192 max_ms 192 (1/2 shards slow)") !=
           std::string::npos);

    // Late async RADOS op formatting (e.g., slow bucket_complete_op).
    idx_op.rgw_req_id = 999;
    std::snprintf(idx_op.rados.cls_ops[0].method_name,
                  sizeof(idx_op.rados.cls_ops[0].method_name),
                  "bucket_complete_op");
    std::string async_line =
        format_rgw_async_rados_line(idx_op, "bkt-large/k1", rt_off);
    assert(async_line ==
           "12:00:08.292 rados_async pid 22003 req 999 target bkt-large/k1 "
           "sent 12:00:08.100 tid 5001 pg 6.3 osd 0 acting [0,2] W size 0 "
           "lat 192000 object .dir.abc.1.0 ops [call(rgw.bucket_complete_op)]");
  }

  // 9. Live stuck in-flight RGW and RADOS op formatting.
  {
    rgw_op_v sev = make_event();
    sev.pid = 22003;
    sev.req_id = 777;
    sev.reshard_block_shard = -1;
    sev.start_stamp = 10000 * MS;
    sev.auth_stamp = 10001 * MS;
    sev.perm_stamp = 10002 * MS;
    sev.exec_stamp = 10003 * MS;
    sev.commit_stamp = 10004 * MS;
    std::snprintf(sev.op_name, sizeof(sev.op_name), "21RGWPutObj_ObjStore_S3");

    uint64_t now_ns = 15250 * MS;
    std::string sline = format_rgw_stuck_op_line(sev, now_ns, 1, rt_off);
    assert(sline ==
           "12:00:15.250 rgw_stuck pid 22003 req 777 op PutObj elapsed 5250ms "
           "stage exec started 12:00:10.000 inflight_rados 1");

    // Active reshard block reflected on stuck op.
    sev.reshard_block_start = 10100 * MS;
    sev.reshard_block_shard = 0;
    std::string rblk = format_rgw_stuck_op_line(sev, now_ns, 0, rt_off);
    assert(rblk.find("reshard_block 5150ms@12:00:10.100(shard=0)") !=
           std::string::npos);

    rgw_rados_op_v srop = {};
    srop.rgw_req_id = 777;
    srop.rados.pid = 22003;
    srop.rados.tid = 30659;
    srop.rados.m_pool = 6;
    srop.rados.m_seed = 0x3;
    srop.rados.target_osd = 0;
    srop.rados.acting[0] = 0;
    srop.rados.acting[1] = 2;
    srop.rados.acting[2] = -1;
    srop.rados.rw = CEPH_OSD_FLAG_WRITE;
    srop.rados.sent_stamp = 10005 * MS;
    srop.rados.ops_size = 1;
    srop.rados.ops[0] = CEPH_OSD_OP_CALL;
    std::snprintf(srop.rados.cls_ops[0].cls_name,
                  sizeof(srop.rados.cls_ops[0].cls_name), "rgw");
    std::snprintf(srop.rados.cls_ops[0].method_name,
                  sizeof(srop.rados.cls_ops[0].method_name),
                  "bucket_prepare_op");
    std::snprintf(srop.rados.object_name, sizeof(srop.rados.object_name),
                  ".dir.abc.1.0");

    assert(format_rgw_stuck_rados_line(srop, now_ns, false, rt_off) ==
           "  rados stuck sent 12:00:10.005 tid 30659 pg 6.3 osd 0 "
           "acting [0,2] W size 0 elapsed 5245ms object .dir.abc.1.0 "
           "ops [call(rgw.bucket_prepare_op)]");
    assert(format_rgw_stuck_rados_line(srop, now_ns, true, rt_off) ==
           "12:00:15.250 rados_async_stuck pid 22003 req 777 "
           "sent 12:00:10.005 tid 30659 pg 6.3 osd 0 acting [0,2] W size 0 "
           "elapsed 5245ms object .dir.abc.1.0 "
           "ops [call(rgw.bucket_prepare_op)]");
  }

  std::cout << "  [PASS] RADOS op formatting and inline stalls" << std::endl;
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
  test_reshard_tracker();
  test_rgw_rados_and_stalls();
  std::cout << "ALL RGWTRACE UNIT TESTS PASSED SUCCESSFULLY!" << std::endl;
  return 0;
}
