#ifndef RGWTRACE_STAGES_H
#define RGWTRACE_STAGES_H

#include <linux/types.h>

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cxxabi.h>
#include <initializer_list>
#include <string>
#include <vector>

#include "bpf_ceph_types.h"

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
      "_ObjStore_S3", "_ObjStore_SWIFT", "_ObjStore", "_S3", "_SWIFT"};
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
    }
    return sb;
  }
  return uri.empty() ? "-" : sanitize_rgw_str(uri);
}

struct RgwStageLatencies {
  uint64_t sched_us;
  uint64_t auth_us;
  uint64_t perm_us;
  uint64_t data_us;
  uint64_t exec_us;
  uint64_t resp_us;
  uint64_t total_us;
};

inline RgwStageLatencies compute_rgw_stage_latencies(
    const rgw_op_v &ev, const std::string &op_name, int http_status) {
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

  if (ev.auth_stamp > cur) {
    sched_ns = advance(cur, ev.auth_stamp);
    auth_ns = advance(
        cur, first_after(cur, {ev.perm_stamp, ev.exec_stamp, ev.header_stamp,
                               ev.log_stamp, ev.finish_stamp}));
  } else {
    sched_ns = advance(
        cur, first_after(cur, {ev.perm_stamp, ev.exec_stamp, ev.header_stamp,
                               ev.log_stamp, ev.finish_stamp}));
    auth_ns = 0;
  }

  if (ev.perm_stamp != 0) {
    perm_ns = advance(
        cur, first_after(cur, {ev.exec_stamp, ev.header_stamp, ev.log_stamp,
                               ev.finish_stamp}));
  } else {
    perm_ns = 0;
  }

  if (ev.exec_stamp != 0) {
    if (ev.commit_stamp != 0) {
      data_ns = advance(cur, ev.commit_stamp);
      exec_ns = advance(
          cur,
          first_after(cur, {ev.header_stamp, ev.log_stamp, ev.finish_stamp}));
    } else if (op_name == "GetObj" && http_status < 300 &&
               ev.header_stamp != 0) {
      exec_ns = advance(cur, ev.header_stamp);
      data_ns = advance(cur, first_after(cur, {ev.log_stamp, ev.finish_stamp}));
    } else if ((op_name == "PutObj" || op_name == "PostObj") &&
               ev.commit_stamp == 0) {
      data_ns = advance(
          cur,
          first_after(cur, {ev.header_stamp, ev.log_stamp, ev.finish_stamp}));
      exec_ns = 0;
    } else {
      data_ns = 0;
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
          exec_ns / 1000,  resp_ns / 1000, total_ns / 1000};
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

inline std::string rgw_bg_bounded_str(const char *buf, size_t max_len) {
  size_t len = 0;
  while (len < max_len && buf[len] != '\0') {
    ++len;
  }
  return std::string(buf, len);
}

inline std::string format_rgw_bg_target(const struct rgw_bg_v &ev) {
  std::string target = sanitize_rgw_str(
      rgw_bg_bounded_str(ev.target, RGW_BG_TARGET_LEN));
  std::string subtarget = sanitize_rgw_str(
      rgw_bg_bounded_str(ev.subtarget, RGW_BUCKET_NAME_LEN));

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

#endif // RGWTRACE_STAGES_H
