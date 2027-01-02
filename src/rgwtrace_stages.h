#ifndef RGWTRACE_STAGES_H
#define RGWTRACE_STAGES_H

#include <linux/types.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cxxabi.h>
#include <iomanip>
#include <initializer_list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "bpf_ceph_types.h"
#include "radostrace_common.h"

inline std::string format_rgw_op_name(const char *raw_rtti) {
  if (!raw_rtti || raw_rtti[0] == '\0') {
    return "-";
  }

  std::string name;
  int status = 0;
  char *demangled = abi::__cxa_demangle(raw_rtti, nullptr, nullptr, &status);
  if (status == 0 && demangled != nullptr) {
    name.assign(demangled);
    std::free(demangled);
  } else {
    if (demangled != nullptr) {
      std::free(demangled);
    }
    name.assign(raw_rtti);
    size_t i = 0;
    while (i < name.size() &&
           std::isdigit(static_cast<unsigned char>(name[i]))) {
      ++i;
    }
    name.erase(0, i);
  }

  size_t ns_pos = name.rfind("::");
  if (ns_pos != std::string::npos) {
    name.erase(0, ns_pos + 2);
  }

  static const char *const kSuffixes[] = {
      "_ObjStore_S3v2", "_ObjStore_S3", "_ObjStore_SWIFT", "_ObjStore", "_S3",
      "_SWIFT"};
  for (const char *suffix : kSuffixes) {
    std::string s(suffix);
    if (name.size() >= s.size() &&
        name.compare(name.size() - s.size(), s.size(), s) == 0) {
      name.erase(name.size() - s.size());
      break;
    }
  }

  if (name.size() > 4 && name.rfind("RGW_", 0) == 0) {
    name.erase(0, 4);
  } else if (name.size() > 3 && name.rfind("RGW", 0) == 0 &&
             std::isupper(static_cast<unsigned char>(name[3]))) {
    name.erase(0, 3);
  }

  return name.empty() ? "-" : name;
}

inline std::string sanitize_rgw_str(const std::string &in) {
  std::string out;
  out.reserve(in.size());
  for (char ch : in) {
    unsigned char c = static_cast<unsigned char>(ch);
    if (c <= 0x20 || c >= 0x7f) {
      out.push_back('?');
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

inline std::string format_rgw_target(const std::string &bucket,
                                     const std::string &uri) {
  if (!bucket.empty()) {
    std::string sb = sanitize_rgw_str(bucket);
    std::string su = sanitize_rgw_str(uri);
    std::string needle = "/" + sb + "/";
    size_t pos = su.find(needle);
    if (pos != std::string::npos) {
      std::string rest = su.substr(pos + needle.size());
      if (!rest.empty()) {
        return sb + "/" + rest;
      }
      return sb;
    }
    if (su.size() > 1 && su[0] == '/' && su != "/" + sb) {
      return sb + su;
    }
    return sb;
  }
  return uri.empty() ? "-" : sanitize_rgw_str(uri);
}

struct RgwStageLatencies {
  uint64_t sched_us = 0;
  uint64_t auth_us = 0;
  uint64_t perm_us = 0;
  uint64_t data_us = 0;
  uint64_t exec_us = 0;
  uint64_t resp_us = 0;
  uint64_t total_us = 0;
  uint64_t data_start_ns = 0;
  uint64_t exec_start_ns = 0;
};

inline RgwStageLatencies compute_rgw_stage_latencies(
    const rgw_op_v &ev, const std::string &op_name, int http_status,
    const std::string &method = "") {
  auto advance = [](uint64_t &cur, uint64_t next) -> uint64_t {
    if (next > cur) {
      uint64_t d = next - cur;
      cur = next;
      return d;
    }
    return 0;
  };
  auto first_after = [](uint64_t cur,
                        std::initializer_list<uint64_t> cands) -> uint64_t {
    for (uint64_t t : cands) {
      if (t != 0 && t > cur) {
        return t;
      }
    }
    return 0;
  };

  uint64_t cur = ev.start_stamp;
  uint64_t sched_ns = 0;
  uint64_t auth_ns = 0;
  uint64_t perm_ns = 0;
  uint64_t data_ns = 0;
  uint64_t exec_ns = 0;
  uint64_t data_start_ns = 0;
  uint64_t exec_start_ns = 0;

  if (ev.auth_stamp > cur) {
    sched_ns = advance(cur, ev.auth_stamp);
    auth_ns = advance(
        cur, first_after(cur, {ev.perm_stamp, ev.exec_stamp, ev.header_stamp,
                               ev.log_stamp, ev.finish_stamp}));
  } else {
    sched_ns = advance(
        cur, first_after(cur, {ev.perm_stamp, ev.exec_stamp, ev.header_stamp,
                               ev.log_stamp, ev.finish_stamp}));
  }

  if (ev.perm_stamp != 0) {
    perm_ns = advance(
        cur, first_after(cur, {ev.exec_stamp, ev.header_stamp, ev.log_stamp,
                               ev.finish_stamp}));
  }

  if (ev.exec_stamp != 0) {
    if (ev.commit_stamp != 0) {
      data_start_ns = cur;
      data_ns = advance(cur, ev.commit_stamp);
      exec_start_ns = cur;
      exec_ns = advance(
          cur,
          first_after(cur, {ev.header_stamp, ev.log_stamp, ev.finish_stamp}));
    } else if (op_name == "GetObj" && method != "HEAD" && http_status < 300 &&
               ev.header_stamp != 0) {
      exec_start_ns = cur;
      exec_ns = advance(cur, ev.header_stamp);
      data_start_ns = cur;
      data_ns = advance(cur, first_after(cur, {ev.log_stamp, ev.finish_stamp}));
    } else if (op_name == "PutObj" || op_name == "PostObj") {
      data_start_ns = cur;
      data_ns = advance(
          cur,
          first_after(cur, {ev.header_stamp, ev.log_stamp, ev.finish_stamp}));
    } else {
      exec_start_ns = cur;
      exec_ns = advance(
          cur,
          first_after(cur, {ev.header_stamp, ev.log_stamp, ev.finish_stamp}));
    }
  }

  uint64_t resp_ns = advance(cur, ev.finish_stamp);
  uint64_t total_ns = (ev.finish_stamp > ev.start_stamp)
                          ? (ev.finish_stamp - ev.start_stamp)
                          : 0;

  return {sched_ns / 1000, auth_ns / 1000, perm_ns / 1000, data_ns / 1000,
          exec_ns / 1000,  resp_ns / 1000, total_ns / 1000,
          data_start_ns,   exec_start_ns};
}

inline const char *rgw_bg_activity_name(uint32_t bg_type) {
  switch (bg_type) {
    case RGW_BG_GC:
      return "gc";
    case RGW_BG_LC:
      return "lc";
    case RGW_BG_RESHARD:
      return "reshard";
    case RGW_BG_OBJEXP:
      return "objexp";
    case RGW_BG_QUOTA:
      return "quota";
    case RGW_BG_USAGE:
      return "usage";
    case RGW_BG_NOTIFY:
      return "notify";
    default:
      return "unknown";
  }
}

inline std::string bounded_rgw_str(const char *buf, size_t max_len) {
  return std::string(buf, strnlen(buf, max_len));
}

inline std::string format_rgw_bg_target(const struct rgw_bg_v &ev) {
  std::string target = sanitize_rgw_str(
      bounded_rgw_str(ev.target, RGW_BG_TARGET_LEN));
  std::string subtarget = sanitize_rgw_str(
      bounded_rgw_str(ev.subtarget, RGW_BUCKET_NAME_LEN));

  switch (ev.bg_type) {
    case RGW_BG_GC:
      return (ev.shard_id >= 0) ? ("gc." + std::to_string(ev.shard_id)) : "gc";
    case RGW_BG_LC: {
      size_t first = target.find(':');
      if (first == std::string::npos) {
        return target.empty() ? "-" : target;
      }
      size_t second = target.find(':', first + 1);
      std::string tenant = target.substr(0, first);
      std::string bucket = (second == std::string::npos)
                               ? target.substr(first + 1)
                               : target.substr(first + 1, second - first - 1);
      if (bucket.empty()) {
        return target;
      }
      return tenant.empty() ? bucket : (tenant + "/" + bucket);
    }
    case RGW_BG_RESHARD: {
      if (target.empty()) {
        return "-";
      }
      if (ev.shard_id > 0 && ev.count > 0) {
        return target + " (" + std::to_string(ev.shard_id) + "->" +
               std::to_string(ev.count) + " shards)";
      }
      return target;
    }
    case RGW_BG_OBJEXP:
      if (!target.empty() && !subtarget.empty()) {
        return target + "/" + subtarget;
      }
      return target.empty() ? (subtarget.empty() ? "-" : subtarget) : target;
    case RGW_BG_QUOTA:
      return target.empty() ? "-" : target;
    case RGW_BG_USAGE:
      return target.empty() ? "usage_log" : target;
    case RGW_BG_NOTIFY:
      if (!target.empty() && !subtarget.empty()) {
        return target + " -> " + subtarget;
      }
      return target.empty() ? (subtarget.empty() ? "-" : subtarget) : target;
    default:
      (void)subtarget;
      return target.empty() ? "-" : target;
  }
}

inline uint64_t rados_op_latency_us(const struct client_op_v &op) {
  if (op.sent_stamp == 0 || op.finish_stamp < op.sent_stamp) {
    return 0;
  }
  return (op.finish_stamp - op.sent_stamp) / 1000;
}

inline std::string format_rgw_duration_compact(uint64_t ns) {
  uint64_t ms = ns / 1000000ULL;
  if (ms > 0) {
    return std::to_string(ms) + "ms";
  }
  return std::to_string(ns / 1000ULL) + "us";
}

inline std::string format_boot_ts_ms(uint64_t boot_ns, int64_t rt_offset_ns) {
  if (boot_ns == 0) {
    return "";
  }
  int64_t wall_ns = static_cast<int64_t>(boot_ns) + rt_offset_ns;
  if (wall_ns < 0) {
    return "";
  }
  time_t sec = static_cast<time_t>(wall_ns / 1000000000LL);
  long ms = static_cast<long>((wall_ns % 1000000000LL) / 1000000LL);
  struct tm tm_val {};
  localtime_r(&sec, &tm_val);
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%03ld", tm_val.tm_hour,
                tm_val.tm_min, tm_val.tm_sec, ms);
  return std::string(buf);
}

inline constexpr uint64_t RGW_RADOS_SLOW_US = 50000;        // 50 ms
inline constexpr uint64_t RGW_STUCK_THRESHOLD_NS = 5000000000ULL;  // 5 s

inline bool is_rgw_bucket_index_object(const char *object_name,
                                       size_t max_len) {
  return object_name != nullptr && max_len >= 5 &&
         std::strncmp(object_name, ".dir.", 5) == 0;
}

inline std::string format_rgw_rados_op_line(const struct rgw_rados_op_v &rop,
                                            int64_t rt_offset_ns = 0) {
  const struct client_op_v &op = rop.rados;
  std::ostringstream pg_ss;
  pg_ss << op.m_pool << "." << std::hex << op.m_seed;

  std::string sent_ts = format_boot_ts_ms(op.sent_stamp, rt_offset_ns);
  if (sent_ts.empty()) {
    sent_ts = "-";
  }
  std::string acting_str = format_rados_acting(op.acting);
  bool has_extent = false;
  std::string ops_str = format_rados_ops(op, &has_extent, " ");
  std::string oid = sanitize_rgw_str(
      bounded_rgw_str(op.object_name, sizeof(op.object_name)));
  if (oid.empty()) {
    oid = "-";
  }
  uint64_t lat_us = rados_op_latency_us(op);
  const char *wr_str = (op.rw & CEPH_OSD_FLAG_WRITE) ? "W" : "R";

  std::ostringstream out;
  out << "  rados sent " << sent_ts
      << " tid " << op.tid
      << " pg " << pg_ss.str()
      << " osd " << static_cast<int>(op.target_osd)
      << " acting " << acting_str
      << " " << wr_str
      << " size " << op.length
      << " lat " << lat_us;
  if (rop.resends > 0) {
    out << " resends " << rop.resends;
  }
  out << " object " << oid
      << " ops " << ops_str;
  if (has_extent) {
    out << "[" << op.offset << ", " << op.length << "]";
  }
  return out.str();
}

// Format a late/async RADOS op (e.g., Phase-3 bucket_complete_op) that
// finished after its parent foreground RGW request already returned.
inline std::string format_rgw_async_rados_line(const struct rgw_rados_op_v &rop,
                                               const std::string &target,
                                               int64_t rt_offset_ns = 0) {
  const struct client_op_v &op = rop.rados;
  std::string fin_ts = format_boot_ts_ms(op.finish_stamp, rt_offset_ns);
  if (fin_ts.empty()) fin_ts = "-";
  std::string sent_ts = format_boot_ts_ms(op.sent_stamp, rt_offset_ns);
  if (sent_ts.empty()) sent_ts = "-";

  std::ostringstream pg_ss;
  pg_ss << op.m_pool << "." << std::hex << op.m_seed;
  bool has_extent = false;
  std::string ops_str = format_rados_ops(op, &has_extent, " ");
  std::string oid = sanitize_rgw_str(
      bounded_rgw_str(op.object_name, sizeof(op.object_name)));
  if (oid.empty()) oid = "-";
  const char *wr_str = (op.rw & CEPH_OSD_FLAG_WRITE) ? "W" : "R";

  std::ostringstream out;
  out << fin_ts << " rados_async pid " << op.pid
      << " req " << static_cast<unsigned long long>(rop.rgw_req_id)
      << " target " << (target.empty() ? "-" : target)
      << " sent " << sent_ts
      << " tid " << op.tid
      << " pg " << pg_ss.str()
      << " osd " << static_cast<int>(op.target_osd)
      << " acting " << format_rados_acting(op.acting)
      << " " << wr_str
      << " size " << op.length
      << " lat " << rados_op_latency_us(op);
  if (rop.resends > 0) {
    out << " resends " << rop.resends;
  }
  out << " object " << oid
      << " ops " << ops_str;
  if (has_extent) {
    out << "[" << op.offset << ", " << op.length << "]";
  }
  return out.str();
}

inline const char *infer_rgw_inflight_stage(const struct rgw_op_v &ev,
                                            const std::string &op_name) {
  if (ev.header_stamp != 0) {
    return (op_name == "GetObj") ? "data" : "resp";
  }
  if (ev.commit_stamp != 0) {
    return "exec";
  }
  if (ev.exec_stamp != 0) {
    return (op_name == "PutObj" || op_name == "PostObj") ? "data" : "exec";
  }
  if (ev.perm_stamp != 0) {
    return "perm";
  }
  if (ev.auth_stamp != 0) {
    return "auth";
  }
  return "sched";
}

inline std::string format_rgw_stuck_op_line(const struct rgw_op_v &ev,
                                            uint64_t now_ns,
                                            size_t inflight_rados_cnt,
                                            int64_t rt_offset_ns = 0) {
  uint64_t elapsed_ns =
      (now_ns > ev.start_stamp) ? (now_ns - ev.start_stamp) : 0;
  std::string now_ts = format_boot_ts_ms(now_ns, rt_offset_ns);
  if (now_ts.empty()) now_ts = "-";
  std::string start_ts = format_boot_ts_ms(ev.start_stamp, rt_offset_ns);
  if (start_ts.empty()) start_ts = "-";

  std::string op_raw = bounded_rgw_str(ev.op_name, RGW_OP_NAME_LEN);
  std::string op = sanitize_rgw_str(format_rgw_op_name(op_raw.c_str()));
  const char *stage = infer_rgw_inflight_stage(ev, op);

  std::ostringstream out;
  out << now_ts << " rgw_stuck pid " << ev.pid
      << " req " << static_cast<unsigned long long>(ev.req_id)
      << " op " << op
      << " elapsed " << (elapsed_ns / 1000000ULL) << "ms"
      << " stage " << stage
      << " started " << start_ts;
  if (ev.reshard_block_start != 0 && ev.reshard_block_ns == 0) {
    uint64_t blk_ns = (now_ns > ev.reshard_block_start)
                          ? (now_ns - ev.reshard_block_start)
                          : 0;
    std::string blk_ts = format_boot_ts_ms(ev.reshard_block_start, rt_offset_ns);
    out << " reshard_block " << (blk_ns / 1000000ULL) << "ms";
    if (!blk_ts.empty()) out << "@" << blk_ts;
    if (ev.reshard_block_shard >= 0) {
      out << "(shard=" << ev.reshard_block_shard << ")";
    }
  }
  out << " inflight_rados " << inflight_rados_cnt;
  return out.str();
}

inline std::string format_rgw_stuck_rados_line(const struct rgw_rados_op_v &rop,
                                               uint64_t now_ns,
                                               bool orphaned_async,
                                               int64_t rt_offset_ns = 0) {
  const struct client_op_v &op = rop.rados;
  uint64_t elapsed_ns = (now_ns > op.sent_stamp) ? (now_ns - op.sent_stamp) : 0;
  std::string sent_ts = format_boot_ts_ms(op.sent_stamp, rt_offset_ns);
  if (sent_ts.empty()) sent_ts = "-";

  std::ostringstream pg_ss;
  pg_ss << op.m_pool << "." << std::hex << op.m_seed;
  bool has_extent = false;
  std::string ops_str = format_rados_ops(op, &has_extent, " ");
  std::string oid = sanitize_rgw_str(
      bounded_rgw_str(op.object_name, sizeof(op.object_name)));
  if (oid.empty()) oid = "-";
  const char *wr_str = (op.rw & CEPH_OSD_FLAG_WRITE) ? "W" : "R";

  std::ostringstream out;
  if (orphaned_async) {
    std::string now_ts = format_boot_ts_ms(now_ns, rt_offset_ns);
    if (now_ts.empty()) now_ts = "-";
    out << now_ts << " rados_async_stuck pid " << op.pid
        << " req " << static_cast<unsigned long long>(rop.rgw_req_id)
        << " sent " << sent_ts;
  } else {
    out << "  rados stuck sent " << sent_ts;
  }
  out << " tid " << op.tid
      << " pg " << pg_ss.str()
      << " osd " << static_cast<int>(op.target_osd)
      << " acting " << format_rados_acting(op.acting)
      << " " << wr_str
      << " size " << op.length
      << " elapsed " << (elapsed_ns / 1000000ULL) << "ms";
  if (rop.resends > 0) {
    out << " resends " << rop.resends;
  }
  out << " object " << oid
      << " ops " << ops_str;
  if (has_extent) {
    out << "[" << op.offset << ", " << op.length << "]";
  }
  return out.str();
}

// Tracks bucket-index (.dir.*) RADOS ops to highlight hot/unsharded index
// shards on exit when slow index ops were observed.
class HotIndexShardTracker {
 public:
  struct ShardStats {
    std::string oid;
    std::string pg;
    int osd = -1;
    std::string bucket;
    uint64_t slow_ops = 0;
    uint64_t sum_us = 0;
    uint64_t max_us = 0;
    uint64_t resends = 0;
  };

  void record(const std::string &bucket, const struct rgw_rados_op_v &rop) {
    if (!is_rgw_bucket_index_object(rop.rados.object_name,
                                    sizeof(rop.rados.object_name))) {
      return;
    }
    std::string oid = sanitize_rgw_str(
        bounded_rgw_str(rop.rados.object_name, sizeof(rop.rados.object_name)));
    if (oid.empty()) return;

    if (!bucket.empty()) {
      auto &seen = bucket_shards_[bucket];
      if (seen.size() < 4096) {
        seen.insert(oid);
      }
    }

    uint64_t lat_us = rados_op_latency_us(rop.rados);
    if (lat_us < RGW_RADOS_SLOW_US && rop.resends == 0) {
      return;
    }

    auto &st = shards_[oid];
    if (st.oid.empty()) {
      st.oid = oid;
    }
    std::ostringstream pg_ss;
    pg_ss << rop.rados.m_pool << "." << std::hex << rop.rados.m_seed;
    st.pg = pg_ss.str();
    st.osd = static_cast<int>(rop.rados.target_osd);
    if (!bucket.empty() && st.bucket.empty()) {
      st.bucket = bucket;
    }
    st.slow_ops++;
    st.sum_us += lat_us;
    if (lat_us > st.max_us) st.max_us = lat_us;
    st.resends += rop.resends;
    if (!bucket.empty()) {
      bucket_slow_shards_[bucket].insert(oid);
    }
  }

  bool empty() const { return shards_.empty(); }

  std::vector<std::string> format_summary(size_t max_rows = 5) const {
    std::vector<std::string> lines;
    if (shards_.empty()) return lines;

    std::vector<const ShardStats *> ranked;
    ranked.reserve(shards_.size());
    for (const auto &kv : shards_) {
      ranked.push_back(&kv.second);
    }
    std::sort(ranked.begin(), ranked.end(),
              [](const ShardStats *a, const ShardStats *b) {
                if (a->slow_ops != b->slow_ops) {
                  return a->slow_ops > b->slow_ops;
                }
                return a->max_us > b->max_us;
              });

    size_t limit = std::min(max_rows, ranked.size());
    for (size_t i = 0; i < limit; ++i) {
      const ShardStats *s = ranked[i];
      uint64_t avg_ms = s->slow_ops ? ((s->sum_us / s->slow_ops) / 1000ULL) : 0;
      uint64_t max_ms = s->max_us / 1000ULL;
      std::ostringstream oss;
      oss << "hot_index object " << s->oid
          << " pg " << s->pg
          << " osd " << s->osd;
      if (!s->bucket.empty()) {
        oss << " bucket " << s->bucket;
      }
      oss << " slow_ops " << s->slow_ops
          << " avg_ms " << avg_ms
          << " max_ms " << max_ms;
      if (s->resends > 0) {
        oss << " resends " << s->resends;
      }
      if (!s->bucket.empty()) {
        auto it_seen = bucket_shards_.find(s->bucket);
        auto it_slow = bucket_slow_shards_.find(s->bucket);
        size_t n_seen = (it_seen != bucket_shards_.end()) ? it_seen->second.size() : 0;
        size_t n_slow = (it_slow != bucket_slow_shards_.end()) ? it_slow->second.size() : 0;
        if (n_seen == 1 && s->slow_ops >= 3) {
          oss << " (1 shard seen -> check sharding/large-omap)";
        } else if (n_seen > 1) {
          oss << " (" << n_slow << "/" << n_seen << " shards slow)";
        }
      }
      lines.push_back(oss.str());
    }
    return lines;
  }

 private:
  std::map<std::string, ShardStats> shards_;
  std::map<std::string, std::set<std::string>> bucket_shards_;
  std::map<std::string, std::set<std::string>> bucket_slow_shards_;
};

// Summarize stalls/delays observed during a foreground RGW op for inline
// printing on the op's headerless line. Each stall includes `@HH:MM:SS.mmm`
// recording when the op first entered that stall. Returns an empty string
// when the op completed cleanly without stalls.
inline std::string format_rgw_op_stalls(
    const struct rgw_op_v &ev,
    const RgwStageLatencies &lat,
    const std::string &op_name,
    int http_status,
    const std::vector<struct rgw_rados_op_v> &rados_ops,
    bool rados_enabled,
    int64_t rt_offset_ns = 0) {
  std::vector<std::string> reasons;
  auto at_ts = [rt_offset_ns](uint64_t boot_ns) -> std::string {
    std::string ts = format_boot_ts_ms(boot_ns, rt_offset_ns);
    return ts.empty() ? "" : ("@" + ts);
  };

  // 1. Bucket index resharding block.
  if (ev.reshard_block_ns > 0 || ev.reshard_block_retries > 0 ||
      ev.reshard_waits > 0) {
    std::ostringstream oss;
    oss << "reshard_block:" << format_rgw_duration_compact(ev.reshard_block_ns)
        << at_ts(ev.reshard_block_start);
    std::vector<std::string> attrs;
    if (ev.reshard_block_shard >= 0) {
      attrs.push_back("shard=" + std::to_string(ev.reshard_block_shard));
    }
    if (ev.reshard_waits > 0) {
      attrs.push_back("waits=" + std::to_string(ev.reshard_waits));
    }
    if (ev.reshard_block_retries > 1) {
      attrs.push_back("retries=" + std::to_string(ev.reshard_block_retries));
    }
    if (!attrs.empty()) {
      oss << "(";
      for (size_t i = 0; i < attrs.size(); ++i) {
        if (i) oss << ",";
        oss << attrs[i];
      }
      oss << ")";
    }
    reasons.push_back(oss.str());
  }

  // 2. Rate limiting (HTTP 429 or HTTP 503 with ERR_RATE_LIMITED = -2201).
  if (http_status == 429 || (http_status == 503 && ev.ret == -2201)) {
    uint64_t rl_start =
        ev.exec_stamp ? ev.exec_stamp
                      : (ev.header_stamp ? ev.header_stamp : ev.start_stamp);
    reasons.push_back("rate_limited" + at_ts(rl_start));
  }

  // 3 & 4. RADOS OSD resends and slow individual OSD ops (distinguishing
  //        bucket-index .dir.* shards from data/other pool ops).
  uint64_t rados_total_us = 0;
  uint32_t total_resends = 0;
  uint64_t earliest_resend_ns = 0;
  const struct rgw_rados_op_v *worst_resend = nullptr;
  uint64_t slowest_idx_us = 0;
  uint64_t earliest_idx_ns = 0;
  size_t slow_idx_cnt = 0;
  const struct rgw_rados_op_v *slowest_idx_op = nullptr;
  uint64_t slowest_us = 0;
  uint64_t earliest_slow_ns = 0;
  size_t slow_rados_cnt = 0;
  const struct rgw_rados_op_v *slowest_op = nullptr;

  for (const auto &rop : rados_ops) {
    uint64_t lus = rados_op_latency_us(rop.rados);
    rados_total_us += lus;
    if (rop.resends > 0) {
      total_resends += rop.resends;
      uint64_t rts =
          rop.first_resend_stamp ? rop.first_resend_stamp : rop.rados.sent_stamp;
      if (rts != 0 && (earliest_resend_ns == 0 || rts < earliest_resend_ns)) {
        earliest_resend_ns = rts;
      }
      if (!worst_resend || rop.resends > worst_resend->resends) {
        worst_resend = &rop;
      }
    }
    if (lus >= RGW_RADOS_SLOW_US) {
      if (is_rgw_bucket_index_object(rop.rados.object_name,
                                     sizeof(rop.rados.object_name))) {
        slow_idx_cnt++;
        if (rop.rados.sent_stamp != 0 &&
            (earliest_idx_ns == 0 || rop.rados.sent_stamp < earliest_idx_ns)) {
          earliest_idx_ns = rop.rados.sent_stamp;
        }
        if (!slowest_idx_op || lus > slowest_idx_us) {
          slowest_idx_us = lus;
          slowest_idx_op = &rop;
        }
      } else {
        slow_rados_cnt++;
        if (rop.rados.sent_stamp != 0 &&
            (earliest_slow_ns == 0 || rop.rados.sent_stamp < earliest_slow_ns)) {
          earliest_slow_ns = rop.rados.sent_stamp;
        }
        if (!slowest_op || lus > slowest_us) {
          slowest_us = lus;
          slowest_op = &rop;
        }
      }
    }
  }

  auto format_rados_tag = [](const struct rgw_rados_op_v &rop) {
    std::ostringstream pg_ss;
    pg_ss << rop.rados.m_pool << "." << std::hex << rop.rados.m_seed;
    std::string ops = format_rados_ops(rop.rados, nullptr, ",");
    std::ostringstream tag;
    tag << "osd." << static_cast<int>(rop.rados.target_osd)
        << ",pg=" << pg_ss.str()
        << ",ops=" << ops;
    return tag.str();
  };

  if (total_resends > 0 && worst_resend != nullptr) {
    reasons.push_back("rados_resend:" + std::to_string(total_resends) +
                      at_ts(earliest_resend_ns) + "(" +
                      format_rados_tag(*worst_resend) + ")");
  }
  if (slowest_idx_op != nullptr) {
    std::ostringstream oss;
    oss << "bucket_index_slow:" << (slowest_idx_us / 1000) << "ms"
        << at_ts(earliest_idx_ns) << "("
        << format_rados_tag(*slowest_idx_op);
    if (slow_idx_cnt > 1) {
      oss << ",+" << (slow_idx_cnt - 1) << "more";
    }
    oss << ")";
    reasons.push_back(oss.str());
  }
  if (slowest_op != nullptr) {
    std::ostringstream oss;
    oss << "rados_slow:" << (slowest_us / 1000) << "ms"
        << at_ts(earliest_slow_ns) << "("
        << format_rados_tag(*slowest_op);
    if (slow_rados_cnt > 1) {
      oss << ",+" << (slow_rados_cnt - 1) << "more";
    }
    oss << ")";
    reasons.push_back(oss.str());
  }

  // 5. Slow authentication (Keystone / LDAP / STS / user metadata).
  constexpr uint64_t kAuthSlowUs = 50000;  // 50 ms
  if (lat.auth_us >= kAuthSlowUs) {
    reasons.push_back("auth_slow:" + std::to_string(lat.auth_us / 1000) + "ms" +
                      at_ts(ev.auth_stamp));
  }

  // 6. Frontend / dmClock / coroutine scheduler wait.
  constexpr uint64_t kSchedSlowUs = 20000;  // 20 ms
  if (lat.sched_us >= kSchedSlowUs) {
    reasons.push_back("sched_wait:" + std::to_string(lat.sched_us / 1000) +
                      "ms" + at_ts(ev.start_stamp));
  }

  // 7. Client-side body I/O stall (data stage slow while RADOS itself was fast).
  constexpr uint64_t kStageSlowUs = 100000;  // 100 ms
  bool is_data_op =
      (op_name == "PutObj" || op_name == "PostObj" || op_name == "GetObj");
  if (rados_enabled && is_data_op && ev.reshard_block_ns == 0 &&
      lat.data_us >= kStageSlowUs &&
      lat.data_us > 2 * rados_total_us + 50000) {
    uint64_t data_ts =
        lat.data_start_ns
            ? lat.data_start_ns
            : ((op_name == "GetObj" && ev.header_stamp != 0) ? ev.header_stamp
                                                             : ev.exec_stamp);
    reasons.push_back("client_io:" + std::to_string(lat.data_us / 1000) + "ms" +
                      at_ts(data_ts));
  }

  // 8. Unexplained RGW-side exec stall (internal lock/cache/external wait).
  if (rados_enabled && ev.reshard_block_ns == 0 &&
      lat.exec_us >= kStageSlowUs &&
      lat.exec_us > 2 * rados_total_us + 50000) {
    uint64_t exec_ts =
        lat.exec_start_ns ? lat.exec_start_ns
                          : (ev.commit_stamp ? ev.commit_stamp : ev.exec_stamp);
    reasons.push_back("exec_wait:" + std::to_string(lat.exec_us / 1000) + "ms" +
                      at_ts(exec_ts));
  }

  if (reasons.empty()) {
    return "";
  }
  std::ostringstream joined;
  joined << "[";
  for (size_t i = 0; i < reasons.size(); ++i) {
    if (i) joined << ", ";
    joined << reasons[i];
  }
  joined << "]";
  return joined.str();
}

#endif // RGWTRACE_STAGES_H
