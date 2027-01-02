#ifndef RGWTRACE_RESHARD_H
#define RGWTRACE_RESHARD_H

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "bpf_ceph_types.h"
#include "rgwtrace_stages.h"

inline const char *rgw_reshard_phase_name(uint32_t phase) {
  switch (phase) {
    case RGW_RESHARD_PHASE_INIT:
      return "init";
    case RGW_RESHARD_PHASE_LOGRECORD:
      return "logrecord";
    case RGW_RESHARD_PHASE_BLOCKING:
      return "blocking";
    case RGW_RESHARD_PHASE_COMMIT:
      return "commit";
    default:
      return "unknown";
  }
}

inline int parse_reshard_oid_shard(const std::string &oid,
                                   uint32_t old_shards) {
  if (oid.empty()) {
    return -1;
  }
  if (old_shards == 1) {
    return 0;
  }
  size_t dot = oid.rfind('.');
  if (dot == std::string::npos || dot + 1 >= oid.size()) {
    return -1;
  }
  uint64_t val = 0;
  for (size_t i = dot + 1; i < oid.size(); ++i) {
    unsigned char ch = static_cast<unsigned char>(oid[i]);
    if (!std::isdigit(ch)) {
      return -1;
    }
    val = val * 10 + static_cast<uint64_t>(ch - '0');
    if (val > 1000000ULL) {
      return -1;
    }
  }
  if (old_shards > 1 && val >= old_shards) {
    return -1;
  }
  return static_cast<int>(val);
}

inline std::string extract_reshard_oid_base(const std::string &oid,
                                            uint32_t old_shards) {
  if (oid.empty()) {
    return "-";
  }
  if (old_shards == 1) {
    return oid;
  }
  int sid = parse_reshard_oid_shard(oid, old_shards);
  if (sid < 0) {
    return oid;
  }
  size_t dot = oid.rfind('.');
  return (dot == std::string::npos) ? oid : oid.substr(0, dot);
}

inline std::string format_keys_per_shard(
    const std::map<int, uint64_t> &shard_keys) {
  if (shard_keys.empty()) {
    return "";
  }
  if (shard_keys.size() == 1) {
    return std::to_string(shard_keys.begin()->second) + "(1 shard)";
  }
  uint64_t mn = std::numeric_limits<uint64_t>::max();
  uint64_t mx = 0;
  uint64_t sum = 0;
  for (const auto &kv : shard_keys) {
    mn = std::min(mn, kv.second);
    mx = std::max(mx, kv.second);
    sum += kv.second;
  }
  uint64_t avg = sum / shard_keys.size();
  std::ostringstream oss;
  oss << "min:" << mn << "/avg:" << avg << "/max:" << mx << "("
      << shard_keys.size() << " shards)";
  return oss.str();
}

struct ReshardOutputLine {
  uint32_t pid = 0;
  uint32_t tid = 0;
  std::string event;
  int ret = 0;
  uint64_t lat_us = 0;
  std::string bucket;
  std::string line;
  std::string detail;
};

class ReshardTracker {
 public:
  uint64_t progress_interval_ns = 1000000000ULL;       // 1s
  uint64_t client_only_interval_ns = 2000000000ULL;    // 2s
  uint64_t stall_threshold_ns = 5000000000ULL;         // 5s

  struct ActiveSession {
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string bucket;
    uint32_t old_shards = 0;
    uint32_t new_shards = 0;
    uint32_t phase = RGW_RESHARD_PHASE_INIT;
    uint64_t start_ns = 0;
    uint64_t phase_start_ns = 0;
    uint64_t logrecord_ns = 0;
    uint64_t blocking_ns = 0;
    uint64_t commit_ns = 0;
    uint64_t inv_keys = 0;
    uint64_t inc_keys = 0;
    int cur_shard = -1;
    std::set<int> inv_shards_done;
    std::set<int> inc_shards_done;
    std::map<int, uint64_t> inv_shard_keys;
    std::map<int, uint64_t> inc_shard_keys;
    uint64_t last_progress_ns = 0;
    uint64_t last_emit_ns = 0;
    uint64_t prev_emit_keys = 0;
    uint64_t prev_emit_ns = 0;
    uint64_t batch_count = 0;
    uint64_t last_batch_us = 0;
    uint64_t max_batch_us = 0;
    uint64_t blocked_ops_total = 0;
    uint64_t max_blocked_wait_us = 0;
    bool entered_do_reshard = false;
    bool saw_logrecord = false;
    bool mid_attach = false;
    bool stalled = false;
  };

  struct BlockedClientOp {
    uint32_t pid = 0;
    uint64_t cookie = 0;
    std::string bucket;
    std::string obj;
    std::string op_name;
    int shard_id = -1;
    uint64_t start_ns = 0;
    uint32_t retries = 1;
  };

  std::vector<ReshardOutputLine> handle_event(const struct rgw_reshard_v &ev) {
    std::vector<ReshardOutputLine> out;
    switch (ev.ev_type) {
      case RGW_RESHARD_EV_QUEUED:
        on_queued(ev, out);
        break;
      case RGW_RESHARD_EV_START:
        on_start(ev, out);
        break;
      case RGW_RESHARD_EV_PHASE:
        on_phase(ev, out);
        break;
      case RGW_RESHARD_EV_BATCH:
        on_batch(ev, out);
        break;
      case RGW_RESHARD_EV_DONE:
        on_done(ev, out);
        break;
      case RGW_RESHARD_EV_CLIENT_BLOCKED:
        on_client_blocked(ev, out);
        break;
      case RGW_RESHARD_EV_CLIENT_UNBLOCKED:
        on_client_unblocked(ev, out);
        break;
      default:
        break;
    }
    return out;
  }

  std::vector<ReshardOutputLine> tick(uint64_t now_ns) {
    std::vector<ReshardOutputLine> out;
    std::set<std::pair<uint32_t, std::string>> covered_buckets;

    for (auto &kv : sessions_) {
      ActiveSession &st = kv.second;
      covered_buckets.insert({st.pid, st.bucket});
      if (now_ns < st.last_emit_ns ||
          (now_ns - st.last_emit_ns) < progress_interval_ns) {
        continue;
      }
      emit_progress(st, now_ns, /*resumed=*/false, out);
    }

    // Also report blocked client ops for buckets whose reshard is running on
    // another RGW daemon or whose commit finished while clients still wait.
    std::map<std::pair<uint32_t, std::string>, std::pair<uint64_t, uint64_t>>
        orphan_blocked;
    for (const auto &kv : blocked_ops_) {
      const BlockedClientOp &op = kv.second;
      auto bkey = std::make_pair(op.pid, op.bucket);
      if (covered_buckets.count(bkey) != 0) {
        continue;
      }
      auto &agg = orphan_blocked[bkey];
      agg.first++;
      uint64_t wait_ms =
          (now_ns > op.start_ns) ? ((now_ns - op.start_ns) / 1000000ULL) : 0;
      agg.second = std::max(agg.second, wait_ms);
    }
    for (const auto &kv : orphan_blocked) {
      uint64_t &last_emit = orphan_last_emit_[kv.first];
      if (last_emit != 0 && now_ns >= last_emit &&
          (now_ns - last_emit) < client_only_interval_ns) {
        continue;
      }
      last_emit = now_ns;
      std::ostringstream detail;
      detail << "bucket=" << kv.first.second
             << " blocked_now=" << kv.second.first
             << " max_wait_ms=" << kv.second.second;
      ReshardOutputLine line;
      line.pid = kv.first.first;
      line.event = "blocking_clients";
      line.lat_us = kv.second.second * 1000ULL;
      line.bucket = kv.first.second;
      line.detail = detail.str();
      line.line = "event=blocking_clients pid=" +
                  std::to_string(kv.first.first) + " " + line.detail;
      out.push_back(std::move(line));
    }
    return out;
  }

  std::vector<ReshardOutputLine> flush_snapshot(uint64_t now_ns) {
    std::vector<ReshardOutputLine> out;
    std::set<std::pair<uint32_t, std::string>> covered;
    for (auto &kv : sessions_) {
      ActiveSession &st = kv.second;
      covered.insert({st.pid, st.bucket});
      emit_progress(st, now_ns, /*resumed=*/false, out, "snapshot");
    }
    std::map<std::pair<uint32_t, std::string>, std::pair<uint64_t, uint64_t>>
        orphan_blocked;
    for (const auto &kv : blocked_ops_) {
      const BlockedClientOp &op = kv.second;
      auto bkey = std::make_pair(op.pid, op.bucket);
      if (covered.count(bkey) != 0) {
        continue;
      }
      auto &agg = orphan_blocked[bkey];
      agg.first++;
      uint64_t wait_ms =
          (now_ns > op.start_ns) ? ((now_ns - op.start_ns) / 1000000ULL) : 0;
      agg.second = std::max(agg.second, wait_ms);
    }
    for (const auto &kv : orphan_blocked) {
      std::ostringstream detail;
      detail << "bucket=" << kv.first.second
             << " blocked_now=" << kv.second.first
             << " max_wait_ms=" << kv.second.second;
      ReshardOutputLine line;
      line.pid = kv.first.first;
      line.event = "snapshot";
      line.lat_us = kv.second.second * 1000ULL;
      line.bucket = kv.first.second;
      line.detail = detail.str();
      line.line = "event=snapshot pid=" + std::to_string(kv.first.first) +
                  " " + line.detail;
      out.push_back(std::move(line));
    }
    return out;
  }

  size_t active_session_count() const { return sessions_.size(); }
  size_t blocked_client_count() const { return blocked_ops_.size(); }

 private:
  std::map<std::pair<uint32_t, uint32_t>, ActiveSession> sessions_;
  std::map<std::pair<uint32_t, uint64_t>, BlockedClientOp> blocked_ops_;
  std::map<std::pair<uint32_t, std::string>, uint64_t> orphan_last_emit_;

  static std::string clean_bucket(const char *buf) {
    std::string s = sanitize_rgw_str(bounded_rgw_str(buf, RGW_BUCKET_NAME_LEN));
    return s.empty() ? "-" : s;
  }

  static std::string clean_detail(const char *buf) {
    return sanitize_rgw_str(bounded_rgw_str(buf, RGW_BG_TARGET_LEN));
  }

  static void accumulate_phase_time(ActiveSession &st, uint64_t now_ns) {
    if (st.phase_start_ns == 0 || now_ns <= st.phase_start_ns) {
      return;
    }
    uint64_t dt = now_ns - st.phase_start_ns;
    if (st.phase == RGW_RESHARD_PHASE_LOGRECORD) {
      st.logrecord_ns += dt;
    } else if (st.phase == RGW_RESHARD_PHASE_BLOCKING) {
      st.blocking_ns += dt;
    } else if (st.phase == RGW_RESHARD_PHASE_COMMIT) {
      st.commit_ns += dt;
    }
  }

  void count_blocked_for_bucket(uint32_t pid, const std::string &bucket,
                                uint64_t now_ns, uint64_t *blocked_now,
                                uint64_t *max_wait_ms) const {
    uint64_t cnt = 0;
    uint64_t max_ms = 0;
    for (const auto &kv : blocked_ops_) {
      const BlockedClientOp &op = kv.second;
      if (op.pid == pid && op.bucket == bucket) {
        cnt++;
        if (now_ns > op.start_ns) {
          max_ms = std::max<uint64_t>(max_ms,
                                      (now_ns - op.start_ns) / 1000000ULL);
        }
      }
    }
    *blocked_now = cnt;
    *max_wait_ms = max_ms;
  }

  ActiveSession *find_session_by_bucket(uint32_t pid,
                                        const std::string &bucket) {
    for (auto &kv : sessions_) {
      if (kv.second.pid == pid && kv.second.bucket == bucket) {
        return &kv.second;
      }
    }
    // If a mid-reshard session only knows an OID prefix and there is a single
    // active session on this PID, bind its human bucket name.
    ActiveSession *single_mid = nullptr;
    int mid_count = 0;
    for (auto &kv : sessions_) {
      if (kv.second.pid == pid && kv.second.mid_attach) {
        single_mid = &kv.second;
        mid_count++;
      }
    }
    if (mid_count == 1 && single_mid != nullptr && !bucket.empty() &&
        bucket != "-") {
      if (single_mid->bucket.rfind(".dir.", 0) == 0 ||
          single_mid->bucket == "-") {
        single_mid->bucket = bucket;
      }
      return single_mid;
    }
    return nullptr;
  }

  static uint64_t current_pass_keys(const ActiveSession &st) {
    return (st.saw_logrecord && st.phase == RGW_RESHARD_PHASE_BLOCKING)
               ? st.inc_keys
               : st.inv_keys;
  }

  void on_queued(const struct rgw_reshard_v &ev,
                 std::vector<ReshardOutputLine> &out) {
    std::string bucket = clean_bucket(ev.bucket);
    uint32_t cur_shards = (ev.old_shards > 0) ? ev.old_shards : 1;
    uint32_t new_shards = ev.new_shards;

    std::ostringstream detail;
    detail << "bucket=" << bucket << " shards=" << cur_shards << "->"
           << new_shards;
    if (ev.count > 0) {
      detail << " est_objs=" << ev.count
             << " est_keys_per_shard=" << (ev.count / cur_shards);
    }

    ReshardOutputLine line;
    line.pid = ev.pid;
    line.tid = ev.tid;
    line.event = "queued";
    line.bucket = bucket;
    line.detail = detail.str();
    line.line = "event=queued pid=" + std::to_string(ev.pid) + " " +
                line.detail;
    out.push_back(std::move(line));
  }

  void on_start(const struct rgw_reshard_v &ev,
                std::vector<ReshardOutputLine> &out) {
    auto key = std::make_pair(ev.pid, ev.tid);
    ActiveSession st;
    st.pid = ev.pid;
    st.tid = ev.tid;
    st.bucket = clean_bucket(ev.bucket);
    st.old_shards = (ev.old_shards > 0) ? ev.old_shards : 1;
    st.new_shards = ev.new_shards;
    st.phase = RGW_RESHARD_PHASE_INIT;
    st.start_ns = ev.stamp_ns;
    st.phase_start_ns = ev.stamp_ns;
    st.last_progress_ns = ev.stamp_ns;
    st.last_emit_ns = ev.stamp_ns;
    st.prev_emit_ns = ev.stamp_ns;
    sessions_[key] = st;

    std::ostringstream detail;
    detail << "bucket=" << st.bucket << " shards=" << st.old_shards << "->"
           << st.new_shards;
    ReshardOutputLine line;
    line.pid = ev.pid;
    line.tid = ev.tid;
    line.event = "start";
    line.bucket = st.bucket;
    line.detail = detail.str();
    line.line = "event=start pid=" + std::to_string(ev.pid) +
                " tid=" + std::to_string(ev.tid) + " " + line.detail;
    out.push_back(std::move(line));
  }

  void on_phase(const struct rgw_reshard_v &ev,
                std::vector<ReshardOutputLine> &out) {
    auto key = std::make_pair(ev.pid, ev.tid);
    auto it = sessions_.find(key);
    if (it == sessions_.end()) {
      ActiveSession st;
      st.pid = ev.pid;
      st.tid = ev.tid;
      st.bucket = clean_bucket(ev.bucket);
      st.old_shards = ev.old_shards;
      st.new_shards = ev.new_shards;
      st.start_ns = ev.stamp_ns;
      st.phase_start_ns = ev.stamp_ns;
      st.last_progress_ns = ev.stamp_ns;
      st.last_emit_ns = ev.stamp_ns;
      st.prev_emit_ns = ev.stamp_ns;
      st.mid_attach = (ev.flags & RGW_RESHARD_FLAG_MID_ATTACH) != 0;
      it = sessions_.emplace(key, std::move(st)).first;
    }

    ActiveSession &st = it->second;
    accumulate_phase_time(st, ev.stamp_ns);
    if (ev.old_shards > 0) st.old_shards = ev.old_shards;
    if (ev.new_shards > 0) st.new_shards = ev.new_shards;
    std::string b = clean_bucket(ev.bucket);
    if (b != "-" && (st.bucket.empty() || st.bucket == "-" ||
                     st.bucket.rfind(".dir.", 0) == 0)) {
      st.bucket = b;
    }

    st.phase = ev.phase;
    st.phase_start_ns = ev.stamp_ns;
    st.last_progress_ns = ev.stamp_ns;
    st.last_emit_ns = ev.stamp_ns;
    st.prev_emit_ns = ev.stamp_ns;
    st.prev_emit_keys = 0;
    st.cur_shard = -1;
    st.stalled = false;
    st.entered_do_reshard = true;
    if (ev.phase == RGW_RESHARD_PHASE_LOGRECORD) {
      st.saw_logrecord = true;
    }

    uint64_t elapsed_ms =
        (ev.stamp_ns > st.start_ns) ? ((ev.stamp_ns - st.start_ns) / 1000000ULL) : 0;
    uint64_t blocked_now = 0;
    uint64_t cur_max_wait_ms = 0;
    count_blocked_for_bucket(st.pid, st.bucket, ev.stamp_ns, &blocked_now,
                             &cur_max_wait_ms);

    std::ostringstream detail;
    detail << "bucket=" << st.bucket << " phase="
           << rgw_reshard_phase_name(st.phase);
    if (st.phase == RGW_RESHARD_PHASE_LOGRECORD) {
      detail << "(non-blocking)";
    }
    if (st.old_shards > 0 || st.new_shards > 0) {
      detail << " shards=" << st.old_shards << "->" << st.new_shards;
    }
    if (st.phase == RGW_RESHARD_PHASE_BLOCKING && st.saw_logrecord) {
      detail << " inv_keys=" << st.inv_keys;
      std::string kps = format_keys_per_shard(st.inv_shard_keys);
      if (!kps.empty()) {
        detail << " keys_per_shard=" << kps;
      }
    } else if (st.phase == RGW_RESHARD_PHASE_COMMIT) {
      detail << " inv_keys=" << st.inv_keys;
      if (st.saw_logrecord) {
        detail << " inc_keys=" << st.inc_keys;
      }
      std::string kps = format_keys_per_shard(st.inv_shard_keys);
      if (!kps.empty()) {
        detail << " keys_per_shard=" << kps;
      }
      if (ev.ret < 0) {
        detail << " copy_ret=" << ev.ret;
      }
    }
    if (blocked_now > 0) {
      detail << " blocked_now=" << blocked_now
             << " max_wait_ms=" << cur_max_wait_ms;
    }
    detail << " elapsed_ms=" << elapsed_ms;

    ReshardOutputLine line;
    line.pid = st.pid;
    line.tid = st.tid;
    line.event = "phase";
    line.ret = ev.ret;
    line.lat_us = elapsed_ms * 1000ULL;
    line.bucket = st.bucket;
    line.detail = detail.str();
    line.line = "event=phase pid=" + std::to_string(st.pid) + " " + line.detail;
    out.push_back(std::move(line));
  }

  void on_batch(const struct rgw_reshard_v &ev,
                std::vector<ReshardOutputLine> &out) {
    auto key = std::make_pair(ev.pid, ev.tid);
    std::string oid = clean_detail(ev.detail);
    auto it = sessions_.find(key);
    bool newly_mid_attached = false;
    if (it == sessions_.end()) {
      ActiveSession st;
      st.pid = ev.pid;
      st.tid = ev.tid;
      std::string b = clean_bucket(ev.bucket);
      st.bucket = (b != "-") ? b : extract_reshard_oid_base(oid, ev.old_shards);
      st.old_shards = ev.old_shards;
      st.new_shards = ev.new_shards;
      st.phase = ev.phase;
      st.start_ns = ev.stamp_ns;
      st.phase_start_ns = ev.stamp_ns;
      st.last_progress_ns = ev.stamp_ns;
      st.last_emit_ns = ev.stamp_ns;
      st.prev_emit_ns = ev.stamp_ns;
      st.entered_do_reshard = true;
      st.mid_attach = true;
      if (ev.phase == RGW_RESHARD_PHASE_LOGRECORD) {
        st.saw_logrecord = true;
      }
      it = sessions_.emplace(key, std::move(st)).first;
      newly_mid_attached = true;
    }

    ActiveSession &st = it->second;
    st.entered_do_reshard = true;
    if (ev.old_shards > 0) st.old_shards = ev.old_shards;
    if (ev.new_shards > 0) st.new_shards = ev.new_shards;

    int shard = parse_reshard_oid_shard(oid, st.old_shards);
    bool shard_changed = (shard >= 0 && shard != st.cur_shard);
    if (shard >= 0) {
      st.cur_shard = shard;
    }
    bool truncated = (ev.flags & RGW_RESHARD_FLAG_TRUNCATED) != 0;
    bool is_inc = (st.saw_logrecord && st.phase == RGW_RESHARD_PHASE_BLOCKING);

    if (ev.ret >= 0) {
      if (is_inc) {
        st.inc_keys += ev.count;
        if (shard >= 0) {
          st.inc_shard_keys[shard] += ev.count;
          if (!truncated) {
            st.inc_shards_done.insert(shard);
          }
        }
      } else {
        st.inv_keys += ev.count;
        if (shard >= 0) {
          st.inv_shard_keys[shard] += ev.count;
          if (!truncated) {
            st.inv_shards_done.insert(shard);
          }
        }
      }
    }

    st.batch_count++;
    st.last_batch_us = ev.duration_ns / 1000ULL;
    st.max_batch_us = std::max(st.max_batch_us, st.last_batch_us);

    bool made_progress = (ev.ret >= 0) &&
                         (ev.count > 0 || shard_changed || !truncated);
    bool was_stalled = st.stalled;
    if (made_progress) {
      st.last_progress_ns = ev.stamp_ns;
      st.stalled = false;
    }

    if (newly_mid_attached) {
      st.prev_emit_keys = current_pass_keys(st);
      std::ostringstream detail;
      detail << "bucket=" << st.bucket
             << " phase=" << rgw_reshard_phase_name(st.phase);
      if (shard >= 0) {
        detail << " cur_shard=" << shard;
      }
      detail << " batch_keys=" << ev.count;
      ReshardOutputLine line;
      line.pid = st.pid;
      line.tid = st.tid;
      line.event = "active_mid_reshard";
      line.bucket = st.bucket;
      line.detail = detail.str();
      line.line = "event=active_mid_reshard pid=" + std::to_string(st.pid) +
                  " tid=" + std::to_string(st.tid) + " " + line.detail;
      out.push_back(std::move(line));
    }

    if (ev.ret < 0) {
      std::ostringstream detail;
      detail << "bucket=" << st.bucket
             << " phase=" << rgw_reshard_phase_name(st.phase)
             << " shard=" << shard << " ret=" << ev.ret
             << " lat_us=" << st.last_batch_us;
      ReshardOutputLine line;
      line.pid = st.pid;
      line.tid = st.tid;
      line.event = "batch_error";
      line.ret = ev.ret;
      line.lat_us = st.last_batch_us;
      line.bucket = st.bucket;
      line.detail = detail.str();
      line.line = "event=batch_error pid=" + std::to_string(st.pid) + " " +
                  line.detail;
      out.push_back(std::move(line));
    } else if (was_stalled && made_progress) {
      emit_progress(st, ev.stamp_ns, /*resumed=*/true, out);
    }
  }

  void on_done(const struct rgw_reshard_v &ev,
               std::vector<ReshardOutputLine> &out) {
    auto key = std::make_pair(ev.pid, ev.tid);
    auto it = sessions_.find(key);
    ActiveSession st;
    if (it != sessions_.end()) {
      st = std::move(it->second);
      sessions_.erase(it);
    } else {
      st.pid = ev.pid;
      st.tid = ev.tid;
      st.bucket = clean_bucket(ev.bucket);
      st.old_shards = ev.old_shards;
      st.new_shards = ev.new_shards;
    }

    accumulate_phase_time(st, ev.stamp_ns);
    if (ev.old_shards > 0) st.old_shards = ev.old_shards;
    if (ev.new_shards > 0) st.new_shards = ev.new_shards;
    std::string b = clean_bucket(ev.bucket);
    if (b != "-") st.bucket = b;

    bool do_entered =
        st.entered_do_reshard || ((ev.flags & RGW_RESHARD_FLAG_DO_ENTERED) != 0);
    std::string event_name = "done";
    if (ev.ret == -16) {
      event_name = "lock_busy";
    } else if (ev.ret < 0) {
      event_name = "failed";
    } else if (!do_entered && st.inv_keys == 0 && st.inc_keys == 0) {
      event_name = "skipped";
    }

    uint64_t total_ms = ev.duration_ns / 1000000ULL;
    uint64_t blocked_now = 0;
    uint64_t cur_max_wait_ms = 0;
    count_blocked_for_bucket(st.pid, st.bucket, ev.stamp_ns, &blocked_now,
                             &cur_max_wait_ms);
    uint64_t max_wait_ms =
        std::max<uint64_t>(st.max_blocked_wait_us / 1000ULL, cur_max_wait_ms);

    std::ostringstream detail;
    detail << "bucket=" << st.bucket << " shards=" << st.old_shards << "->"
           << st.new_shards << " ret=" << ev.ret << " total_ms=" << total_ms;
    if (st.logrecord_ns > 0) {
      detail << " logrecord_ms=" << (st.logrecord_ns / 1000000ULL);
    }
    if (st.blocking_ns > 0) {
      detail << " blocking_ms=" << (st.blocking_ns / 1000000ULL);
    }
    if (st.commit_ns > 0) {
      detail << " commit_ms=" << (st.commit_ns / 1000000ULL);
    }
    if (do_entered || st.inv_keys > 0 || st.inc_keys > 0) {
      uint64_t total_keys = st.inv_keys + st.inc_keys;
      detail << " total_keys=" << total_keys;
      if (st.saw_logrecord) {
        detail << "(inv=" << st.inv_keys << ",inc=" << st.inc_keys << ")";
      }
      std::string kps = format_keys_per_shard(st.inv_shard_keys);
      if (!kps.empty()) {
        detail << " keys_per_shard=" << kps;
      }
    }
    detail << " blocked_ops=" << st.blocked_ops_total;
    if (blocked_now > 0) {
      detail << " blocked_now=" << blocked_now;
      orphan_last_emit_[{st.pid, st.bucket}] = ev.stamp_ns;
    }
    if (st.blocked_ops_total > 0 || blocked_now > 0) {
      detail << " max_wait_ms=" << max_wait_ms;
    }

    ReshardOutputLine line;
    line.pid = st.pid;
    line.tid = st.tid;
    line.event = event_name;
    line.ret = ev.ret;
    line.lat_us = ev.duration_ns / 1000ULL;
    line.bucket = st.bucket;
    line.detail = detail.str();
    line.line = "event=" + event_name + " pid=" + std::to_string(st.pid) + " " +
                line.detail;
    out.push_back(std::move(line));
  }

  void on_client_blocked(const struct rgw_reshard_v &ev,
                         std::vector<ReshardOutputLine> &out) {
    std::string bucket = clean_bucket(ev.bucket);
    std::string obj = clean_detail(ev.detail);
    if (obj.empty()) obj = "-";
    std::string op_raw = bounded_rgw_str(ev.op_name, RGW_OP_NAME_LEN);
    std::string op = sanitize_rgw_str(format_rgw_op_name(op_raw.c_str()));

    auto bkey = std::make_pair(ev.pid, ev.op_cookie);
    auto it = blocked_ops_.find(bkey);
    bool is_new = (it == blocked_ops_.end());
    if (is_new) {
      BlockedClientOp bop;
      bop.pid = ev.pid;
      bop.cookie = ev.op_cookie;
      bop.bucket = bucket;
      bop.obj = obj;
      bop.op_name = op;
      bop.shard_id = ev.shard_id;
      bop.start_ns = ev.stamp_ns;
      bop.retries = (ev.retries > 0) ? ev.retries : 1;
      blocked_ops_.emplace(bkey, std::move(bop));
      if (ActiveSession *st = find_session_by_bucket(ev.pid, bucket)) {
        st->blocked_ops_total++;
      }
    } else {
      it->second.retries = ev.retries;
    }

    uint64_t blocked_now = 0;
    uint64_t cur_max_wait_ms = 0;
    count_blocked_for_bucket(ev.pid, bucket, ev.stamp_ns, &blocked_now,
                             &cur_max_wait_ms);
    if (blocked_now == 0) {
      orphan_last_emit_.erase({ev.pid, bucket});
    }

    std::ostringstream detail;
    detail << "bucket=" << bucket << " op=" << op << " shard=" << ev.shard_id
           << " obj=" << obj;
    if (ev.retries > 1) {
      detail << " retry=" << ev.retries
             << " waited_ms=" << (ev.duration_ns / 1000000ULL);
    }
    detail << " blocked_now=" << blocked_now;

    ReshardOutputLine line;
    line.pid = ev.pid;
    line.tid = ev.tid;
    line.event = "client_blocked";
    line.lat_us = ev.duration_ns / 1000ULL;
    line.bucket = bucket;
    line.detail = detail.str();
    line.line = "event=client_blocked pid=" + std::to_string(ev.pid) + " " +
                line.detail;
    out.push_back(std::move(line));
  }

  void on_client_unblocked(const struct rgw_reshard_v &ev,
                           std::vector<ReshardOutputLine> &out) {
    auto bkey = std::make_pair(ev.pid, ev.op_cookie);
    std::string bucket = clean_bucket(ev.bucket);
    std::string obj = clean_detail(ev.detail);
    std::string op_raw = bounded_rgw_str(ev.op_name, RGW_OP_NAME_LEN);
    std::string op = sanitize_rgw_str(format_rgw_op_name(op_raw.c_str()));
    int shard_id = ev.shard_id;

    auto it = blocked_ops_.find(bkey);
    if (it != blocked_ops_.end()) {
      if (bucket == "-") bucket = it->second.bucket;
      if (obj.empty()) obj = it->second.obj;
      if (op == "-") op = it->second.op_name;
      if (shard_id < 0) shard_id = it->second.shard_id;
      blocked_ops_.erase(it);
    }
    if (obj.empty()) obj = "-";

    uint64_t wait_us = ev.duration_ns / 1000ULL;
    if (ActiveSession *st = find_session_by_bucket(ev.pid, bucket)) {
      st->max_blocked_wait_us = std::max(st->max_blocked_wait_us, wait_us);
    }

    uint64_t blocked_now = 0;
    uint64_t cur_max_wait_ms = 0;
    count_blocked_for_bucket(ev.pid, bucket, ev.stamp_ns, &blocked_now,
                             &cur_max_wait_ms);
    if (blocked_now == 0) {
      orphan_last_emit_.erase({ev.pid, bucket});
    }

    std::ostringstream detail;
    detail << "bucket=" << bucket << " op=" << op << " shard=" << shard_id
           << " obj=" << obj << " wait_ms=" << (wait_us / 1000ULL)
           << " retries=" << ev.retries << " blocked_now=" << blocked_now;

    ReshardOutputLine line;
    line.pid = ev.pid;
    line.tid = ev.tid;
    line.event = "client_unblocked";
    line.lat_us = wait_us;
    line.bucket = bucket;
    line.detail = detail.str();
    line.line = "event=client_unblocked pid=" + std::to_string(ev.pid) + " " +
                line.detail;
    out.push_back(std::move(line));
  }

  void emit_progress(ActiveSession &st, uint64_t now_ns, bool resumed,
                     std::vector<ReshardOutputLine> &out,
                     const char *event_name = "progress") {
    uint64_t elapsed_ms =
        (now_ns > st.start_ns) ? ((now_ns - st.start_ns) / 1000000ULL) : 0;
    uint64_t no_prog_ms =
        (now_ns > st.last_progress_ns)
            ? ((now_ns - st.last_progress_ns) / 1000000ULL)
            : 0;
    bool is_stalled =
        !resumed && (no_prog_ms >= (stall_threshold_ns / 1000000ULL));
    if (is_stalled) {
      st.stalled = true;
    }

    uint64_t pass_keys = current_pass_keys(st);
    uint64_t rate = 0;
    if (now_ns > st.prev_emit_ns && pass_keys >= st.prev_emit_keys) {
      uint64_t dt_ms = (now_ns - st.prev_emit_ns) / 1000000ULL;
      if (dt_ms > 0) {
        rate = ((pass_keys - st.prev_emit_keys) * 1000ULL) / dt_ms;
      }
    }

    uint64_t blocked_now = 0;
    uint64_t cur_max_wait_ms = 0;
    count_blocked_for_bucket(st.pid, st.bucket, now_ns, &blocked_now,
                             &cur_max_wait_ms);

    bool is_inc = (st.saw_logrecord && st.phase == RGW_RESHARD_PHASE_BLOCKING);
    const auto &shards_done = is_inc ? st.inc_shards_done : st.inv_shards_done;
    const auto &shard_keys = is_inc ? st.inc_shard_keys : st.inv_shard_keys;

    std::ostringstream detail;
    detail << "bucket=" << st.bucket;
    if (st.old_shards > 0 || st.new_shards > 0) {
      detail << " shards=" << st.old_shards << "->" << st.new_shards;
    }
    detail << " phase=" << rgw_reshard_phase_name(st.phase);
    if (resumed) {
      detail << " state=resumed";
    } else if (is_stalled) {
      char buf[32];
      snprintf(buf, sizeof(buf), "%.1f",
               static_cast<double>(no_prog_ms) / 1000.0);
      detail << " state=STALLED(no_progress=" << buf << "s)";
    } else if (no_prog_ms >= 1000ULL) {
      char buf[32];
      snprintf(buf, sizeof(buf), "%.1f",
               static_cast<double>(no_prog_ms) / 1000.0);
      detail << " state=waiting(no_progress=" << buf << "s)";
    } else {
      detail << " state=progressing";
    }

    if (st.old_shards > 0) {
      detail << " shards_done=" << shards_done.size() << "/" << st.old_shards;
    } else if (st.cur_shard >= 0) {
      detail << " cur_shard=" << st.cur_shard;
    }
    if (is_inc) {
      detail << " inc_keys=" << st.inc_keys;
    } else {
      detail << " copied=" << st.inv_keys;
    }
    detail << " rate=" << rate << "/s";

    std::string kps = format_keys_per_shard(shard_keys);
    if (!kps.empty()) {
      detail << " keys_per_shard=" << kps;
    }
    detail << " blocked_now=" << blocked_now;
    if (blocked_now > 0) {
      detail << " max_wait_ms=" << cur_max_wait_ms;
    }
    detail << " elapsed_ms=" << elapsed_ms;

    st.last_emit_ns = now_ns;
    st.prev_emit_ns = now_ns;
    st.prev_emit_keys = pass_keys;

    ReshardOutputLine line;
    line.pid = st.pid;
    line.tid = st.tid;
    line.event = event_name;
    line.lat_us = elapsed_ms * 1000ULL;
    line.bucket = st.bucket;
    line.detail = detail.str();
    line.line = std::string("event=") + event_name +
                " pid=" + std::to_string(st.pid) + " " + line.detail;
    out.push_back(std::move(line));
  }
};

#endif  // RGWTRACE_RESHARD_H
