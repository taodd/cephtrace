#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <sys/resource.h>

#include <algorithm>
#include <climits>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "rgwtrace.skel.h"

extern "C" {
#include <fcntl.h>
#include <unistd.h>
}

#include "bpf_ceph_types.h"
#include "dwarf_parser.h"
#include "rgwtrace_stages.h"
#include "utils.h"
#include "version_utils.h"

using namespace std;

static const unsigned RINGBUF_DRAIN_INTERVAL_MS = 10;

static const int RGW_PROBE_FG = 1 << 0;
static const int RGW_PROBE_BG = 1 << 1;

static const std::vector<std::string> probe_units = {
    "rgw_common.cc", "rgw_auth.cc", "rgw_process.cc",
    "rgw_putobj_processor.cc", "rgw_rest.cc", "rgw_log.cc",
    "rgw_gc.cc", "cls_refcount_client.cc", "cls_rgw_client.cc", "rgw_reshard.cc",
    "rgw_object_expirer_core.cc", "rgw_quota.cc", "rgw_rados.cc",
    "rgw_pubsub_push.cc", "cls_2pc_queue_client.cc"};

struct RgwProbeDef {
  const char *func;
  int base_id;
  std::vector<std::vector<std::string>> fields;
};

static const std::vector<RgwProbeDef> RGW_PROBE_DEFS = {
    {"req_state::req_state", RGW_HP_REQ_CTOR, {{"id"}}},
    {"Strategy::apply", RGW_HP_AUTH_APPLY, {{"s", "id"}}},
    {"rgw_process_authenticated", RGW_HP_PROC_AUTH, {{"s", "id"}, {"req", "op"}}},
    {"rate_limit", RGW_HP_RATE_LIMIT, {{"s", "id"}}},
    {"RadosWriter::drain",
     RGW_HP_WRITER_DRAIN,
     {{"this", "dpp", "cast:RGWOp", "s", "id"}}},
    {"end_header", RGW_HP_END_HEADER, {{"s", "id"}, {"op"}}},
    {"rgw_log_op", RGW_HP_LOG_OP, {{"s", "id"}, {"op"}}},
    {"req_state::~req_state",
     RGW_HP_REQ_DTOR,
     {{"this", "id"},
      {"this", "err", "http_ret"},
      {"this", "err", "ret"},
      {"this", "obj_size"},
      {"this", "content_length"},
      {"this", "info", "method"},
      {"this", "bucket_name", "_M_string_length"},
      {"this", "bucket_name", "_M_dataplus", "_M_p"},
      {"this", "decoded_uri", "_M_string_length"},
      {"this", "decoded_uri", "_M_dataplus", "_M_p"},
      {"this", "info", "request_uri", "_M_string_length"},
      {"this", "info", "request_uri", "_M_dataplus", "_M_p"}}},
    {"RGWGC::process", RGW_HP_GC_ENTER, {{"index"}}},
    {"cls_refcount_put", RGW_HP_CLS_REFCOUNT, {}},
    {"cls_rgw_lc_set_entry",
     RGW_HP_LC_SET,
     {{"entry", "bucket", "_M_string_length"},
      {"entry", "bucket", "_M_dataplus", "_M_p"},
      {"entry", "status"}}},
    {"cls_rgw_lc_rm_entry",
     RGW_HP_LC_RM,
     {{"entry", "bucket", "_M_string_length"},
      {"entry", "bucket", "_M_dataplus", "_M_p"}}},
    {"RGWReshard::process_entry",
     RGW_HP_RESHARD,
     {{"entry", "bucket_name", "_M_string_length"},
      {"entry", "bucket_name", "_M_dataplus", "_M_p"},
      {"entry", "old_num_shards"},
      {"entry", "new_num_shards"}}},
    {"RGWObjectExpirer::garbage_single_object",
     RGW_HP_OBJEXP,
     {{"hint", "bucket_name", "_M_string_length"},
      {"hint", "bucket_name", "_M_dataplus", "_M_p"},
      {"hint", "obj_key", "name", "_M_string_length"},
      {"hint", "obj_key", "name", "_M_dataplus", "_M_p"}}},
    {"RGWOwnerStatsCache::sync_bucket",
     RGW_HP_QUOTA,
     {{"b", "name", "_M_string_length"},
      {"b", "name", "_M_dataplus", "_M_p"}}},
    {"RGWRados::cls_obj_usage_log_add",
     RGW_HP_USAGE,
     {{"oid", "_M_string_length"}, {"oid", "_M_dataplus", "_M_p"}}},
    {"RGWPubSubEndpoint::create",
     RGW_HP_NOTIF_ENTER,
     {{"topic", "_M_string_length"},
      {"topic", "_M_dataplus", "_M_p"},
      {"endpoint", "_M_string_length"},
      {"endpoint", "_M_dataplus", "_M_p"}}},
    {"cls_2pc_queue_remove_entries", RGW_HP_NOTIF_DONE, {{"entries_to_remove"}}}};

static DwarfParser::probes_t build_rgw_probes() {
  DwarfParser::probes_t probes;
  for (const auto &def : RGW_PROBE_DEFS) {
    probes.emplace(def.func, def.fields);
  }
  return probes;
}

static int find_func_base_id(const std::string &funcname) {
  for (const auto &def : RGW_PROBE_DEFS) {
    if (funcname == def.func) return def.base_id;
  }
  return -1;
}

static std::string proc_root_path(int pid, const std::string &path) {
  return "/proc/" + std::to_string(pid) + "/root" + path;
}

static bool parse_uint64(const std::string &s, uint64_t *out) {
  if (s.empty() || !std::isdigit(static_cast<unsigned char>(s[0]))) {
    return false;
  }
  errno = 0;
  char *end = nullptr;
  unsigned long long val = std::strtoull(s.c_str(), &end, 10);
  if (errno != 0 || end == s.c_str() || *end != '\0') {
    return false;
  }
  *out = static_cast<uint64_t>(val);
  return true;
}

static int rb_drops_fd = -1;
static uint64_t threshold_ms = 0;
static int timeout_sec = -1;
static volatile sig_atomic_t timeout_occurred = 0;
static volatile sig_atomic_t stop_requested = 0;

static std::string json_input_file;
static std::string json_output_file;
static bool import_json = false;
static bool export_json = false;
static bool skip_version_check = false;
static bool list_only = false;
static bool list_embedded = false;
static bool trace_all = false;
static bool csv_enabled = false;
static std::string csv_output_file = "rgwtrace_events.csv";
static FILE *csv_fp = nullptr;
static bool header_printed = false;
static bool bg_header_printed = false;
static int probe_mode = RGW_PROBE_FG;
static std::set<int> process_ids;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
  if (level == LIBBPF_DEBUG) return 0;
  return vfprintf(stderr, format, args);
}

static void signal_handler(int signum) {
  if (signum == SIGALRM) {
    timeout_occurred = 1;
  } else {
    stop_requested = 1;
  }
}

static void report_ringbuf_drops() {
  if (rb_drops_fd < 0) return;
  int ncpus = libbpf_num_possible_cpus();
  if (ncpus <= 0) return;
  std::vector<__u64> vals(ncpus, 0);
  __u32 zero = 0;
  if (bpf_map_lookup_elem(rb_drops_fd, &zero, vals.data()) != 0) return;
  __u64 total = 0;
  for (auto v : vals) total += v;
  if (total > 0) {
    cerr << "Warning: " << total
         << " events were dropped because the ring buffer was full" << endl;
  }
}

static std::string csv_escape(const std::string &s) {
  bool needs_quote = false;
  for (char c : s) {
    if (c == ',' || c == '"' || c == '\n' || c == '\r') {
      needs_quote = true;
      break;
    }
  }
  if (!needs_quote) return s;
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (char c : s) {
    if (c == '"') out.push_back('"');
    out.push_back(c);
  }
  out.push_back('"');
  return out;
}

static void print_console_header() {
  printf("%8s  %8s  %-6s  %-18s  %6s  %10s  %8s  %8s  %8s  %8s  %8s  %8s  %8s  %s\n",
         "pid", "req", "method", "op", "status", "size",
         "sched", "auth", "perm", "data", "exec", "resp", "total", "target");
  fflush(stdout);
}

static void print_bg_console_header() {
  printf("%8s  %8s  %-10s  %10s  %6s  %10s  %s\n",
         "pid", "tid", "activity", "items", "ret", "lat_us", "target");
  fflush(stdout);
}

static int handle_fg_event(const struct rgw_op_v *ev) {
  if (ev->start_stamp == 0 || ev->finish_stamp < ev->start_stamp) return 0;

  int status = (ev->http_ret > 0) ? ev->http_ret : 200;
  uint64_t obj_sz =
      (ev->obj_size > 0)
          ? ev->obj_size
          : (ev->content_length > 0 ? static_cast<uint64_t>(ev->content_length)
                                    : 0);

  std::string method =
      sanitize_rgw_str(bounded_rgw_str(ev->method, RGW_METHOD_LEN));
  if (method.empty()) method = "-";
  std::string op_raw = bounded_rgw_str(ev->op_name, RGW_OP_NAME_LEN);
  std::string op = sanitize_rgw_str(format_rgw_op_name(op_raw.c_str()));
  std::string bucket =
      sanitize_rgw_str(bounded_rgw_str(ev->bucket_name, RGW_BUCKET_NAME_LEN));
  std::string uri = bounded_rgw_str(ev->uri, RGW_URI_LEN);
  std::string target = format_rgw_target(bucket, uri);

  RgwStageLatencies lat = compute_rgw_stage_latencies(*ev, op, status, method);

  if (!header_printed) {
    print_console_header();
    header_printed = true;
  }

  printf("%8u  %8llu  %-6s  %-18s  %6d  %10llu  %8llu  %8llu  %8llu  %8llu  %8llu  %8llu  %8llu  %s\n",
         ev->pid,
         static_cast<unsigned long long>(ev->req_id),
         method.c_str(),
         op.c_str(),
         status,
         static_cast<unsigned long long>(obj_sz),
         static_cast<unsigned long long>(lat.sched_us),
         static_cast<unsigned long long>(lat.auth_us),
         static_cast<unsigned long long>(lat.perm_us),
         static_cast<unsigned long long>(lat.data_us),
         static_cast<unsigned long long>(lat.exec_us),
         static_cast<unsigned long long>(lat.resp_us),
         static_cast<unsigned long long>(lat.total_us),
         target.c_str());

  if (csv_fp != nullptr) {
    fprintf(csv_fp,
            "%u,%llu,%s,%s,%d,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%s,%s\n",
            ev->pid,
            static_cast<unsigned long long>(ev->req_id),
            csv_escape(method).c_str(),
            csv_escape(op).c_str(),
            status,
            static_cast<unsigned long long>(obj_sz),
            static_cast<unsigned long long>(lat.sched_us),
            static_cast<unsigned long long>(lat.auth_us),
            static_cast<unsigned long long>(lat.perm_us),
            static_cast<unsigned long long>(lat.data_us),
            static_cast<unsigned long long>(lat.exec_us),
            static_cast<unsigned long long>(lat.resp_us),
            static_cast<unsigned long long>(lat.total_us),
            csv_escape(bucket).c_str(),
            csv_escape(target).c_str());
  }
  return 0;
}

static int handle_bg_event(const struct rgw_bg_v *ev) {
  if (ev->start_stamp == 0 || ev->finish_stamp < ev->start_stamp) return 0;

  uint64_t lat_us = (ev->finish_stamp - ev->start_stamp) / 1000;
  const char *activity = rgw_bg_activity_name(ev->bg_type);
  std::string target = format_rgw_bg_target(*ev);

  if (probe_mode == RGW_PROBE_BG) {
    if (!bg_header_printed) {
      print_bg_console_header();
      bg_header_printed = true;
    }
    printf("%8u  %8u  %-10s  %10llu  %6d  %10llu  %s\n",
           ev->pid, ev->tid, activity,
           static_cast<unsigned long long>(ev->count),
           ev->ret,
           static_cast<unsigned long long>(lat_us),
           target.c_str());
    if (csv_fp != nullptr) {
      fprintf(csv_fp, "%u,%u,%s,%llu,%d,%llu,%s\n",
              ev->pid, ev->tid,
              csv_escape(activity).c_str(),
              static_cast<unsigned long long>(ev->count),
              ev->ret,
              static_cast<unsigned long long>(lat_us),
              csv_escape(target).c_str());
    }
  } else {
    printf("[bg] pid=%u tid=%u activity=%s items=%llu ret=%d lat_us=%llu target=%s\n",
           ev->pid, ev->tid, activity,
           static_cast<unsigned long long>(ev->count),
           ev->ret,
           static_cast<unsigned long long>(lat_us),
           target.c_str());
    if (csv_fp != nullptr) {
      fprintf(csv_fp,
              "%u,%u,BG,%s,%d,%llu,0,0,0,0,%llu,0,%llu,,%s\n",
              ev->pid, ev->tid,
              csv_escape(activity).c_str(),
              ev->ret,
              static_cast<unsigned long long>(ev->count),
              static_cast<unsigned long long>(lat_us),
              static_cast<unsigned long long>(lat_us),
              csv_escape(target).c_str());
    }
  }
  return 0;
}

static int handle_event(void *ctx, void *data, size_t size) {
  (void)ctx;
  if (size == sizeof(struct rgw_op_v)) {
    return handle_fg_event(static_cast<const struct rgw_op_v *>(data));
  }
  if (size == sizeof(struct rgw_bg_v)) {
    return handle_bg_event(static_cast<const struct rgw_bg_v *>(data));
  }
  return 0;
}

struct RgwProcessInfo {
  int pid;
  std::string exe_path;
  bool is_container;
  std::string traceable;
  std::string version;
  std::string build_id;
};

static std::string get_mnt_ns(int pid) {
  char link_target[256];
  std::string ns_path = "/proc/" + std::to_string(pid) + "/ns/mnt";
  ssize_t len = readlink(ns_path.c_str(), link_target, sizeof(link_target) - 1);
  if (len != -1) {
    link_target[len] = '\0';
    return std::string(link_target);
  }
  return "";
}

static std::vector<RgwProcessInfo> discover_radosgw_processes() {
  std::vector<RgwProcessInfo> results;
  DIR *proc_dir = opendir("/proc");
  if (!proc_dir) {
    cerr << "Error: Could not open /proc directory" << endl;
    return results;
  }

  std::string self_ns = get_mnt_ns(getpid());

  struct dirent *entry;
  while ((entry = readdir(proc_dir)) != nullptr) {
    if (entry->d_type == DT_DIR && isdigit(static_cast<unsigned char>(entry->d_name[0]))) {
      uint64_t parsed_pid = 0;
      if (!parse_uint64(entry->d_name, &parsed_pid) || parsed_pid == 0 ||
          parsed_pid > static_cast<uint64_t>(INT_MAX)) {
        continue;
      }
      int pid = static_cast<int>(parsed_pid);

      std::string exe_path = get_exe_path_for_pid(pid);
      if (exe_path.empty()) {
        std::string cmdline_path = "/proc/" + std::to_string(pid) + "/cmdline";
        std::ifstream cmd_file(cmdline_path, std::ios::binary);
        if (cmd_file) {
          std::getline(cmd_file, exe_path, '\0');
        }
      }

      if (!exe_path.empty() && get_basename(exe_path) == "radosgw") {
        bool is_container = false;
        std::string proc_ns = get_mnt_ns(pid);
        if (!self_ns.empty() && !proc_ns.empty() && self_ns != proc_ns) {
          is_container = true;
        }
        results.push_back({pid, exe_path, is_container, "", "", ""});
      }
    }
  }
  closedir(proc_dir);

  std::sort(results.begin(), results.end(),
            [](const RgwProcessInfo &a, const RgwProcessInfo &b) {
              return a.pid < b.pid;
            });
  return results;
}

static void annotate_traceability(std::vector<RgwProcessInfo> &processes) {
  for (auto &proc : processes) {
    proc.version = "unknown";
    std::string bridged_path = proc_root_path(proc.pid, proc.exe_path);
    std::string build_id = get_elf_build_id(bridged_path);
    proc.build_id = build_id;
    if (build_id.empty()) {
      proc.traceable = "unknown";
      continue;
    }
    std::string matched;
    bool ok = DwarfParser::is_embedded_traceable(
        {{get_basename(proc.exe_path), build_id}}, "rgwtrace", &matched);
    proc.traceable = ok ? "yes" : "no";
    if (ok) {
      if (!matched.empty()) proc.version = matched;
    } else if (!proc.is_container &&
               !check_executable_deleted(proc.pid, "radosgw")) {
      std::string pkg = get_package_version(proc.exe_path);
      if (!pkg.empty() && pkg != "unknown") proc.version = pkg;
    }
  }
}

static void print_discovered_rgws(const std::vector<RgwProcessInfo> &processes,
                                  bool show_traceable = false) {
  if (show_traceable) {
    printf("  %-10s %-12s %-11s %-24s\n", "PID", "Container", "Traceable", "Ceph Version");
    printf("  ------------------------------------------------------------\n");
  } else {
    printf("  %-10s %-12s %-50s\n", "PID", "Container", "Executable Path");
    printf("  ------------------------------------------------------------------------\n");
  }
  for (const auto &proc : processes) {
    std::string container_str = proc.is_container ? "yes" : "no";
    if (show_traceable) {
      std::string traceable_str = proc.traceable.empty() ? "unknown" : proc.traceable;
      std::string version_str = proc.version.empty() ? "unknown" : proc.version;
      printf("  %-10d %-12s %-11s %-24s\n", proc.pid,
             container_str.c_str(), traceable_str.c_str(), version_str.c_str());
    } else {
      printf("  %-10d %-12s %-50s\n", proc.pid, container_str.c_str(), proc.exe_path.c_str());
    }
  }
}

static void print_usage(const char *prog) {
  cout << "Usage: " << prog
       << " [-p <pid1,pid2,...>] [-a] [-b|-B] [-l <ms>] [-t <s>] [-o [file]]"
       << " [-j <file>] [-i <file>] [--skip-version-check] [--list] [--list-embedded] [-V] [-h]\n"
       << "  -p, --pid <pid,...>       Trace specific radosgw PID(s) (comma-separated)\n"
       << "  -a, --all                 Trace ALL traceable radosgw processes on the host\n"
       << "  -b, --background          Trace internal RGW background activities only\n"
       << "  -B, --with-background     Trace both client requests and background activities\n"
       << "  -l, --latency <ms>        In-kernel latency threshold in milliseconds\n"
       << "  -t, --timeout <s>         Execution timeout in seconds\n"
       << "  -o, --output [file]       Write CSV events to file (default: rgwtrace_events.csv)\n"
       << "  -j, --export-json <file>  Export DWARF info to JSON file and exit\n"
       << "  -i, --import-json <file>  Import DWARF info from JSON file\n"
       << "  --skip-version-check      Skip version check when importing DWARF JSON\n"
       << "  --list                    List active radosgw processes and exit\n"
       << "  --list-embedded           List embedded Ceph versions for rgwtrace and exit\n"
       << "  -V, --version             Print version information and exit\n"
       << "  -h, --help                Show this help message\n";
}

static int parse_args(int argc, char **argv) {
  static struct option long_options[] = {
      {"pid", required_argument, 0, 'p'},
      {"all", no_argument, 0, 'a'},
      {"background", no_argument, 0, 'b'},
      {"with-background", no_argument, 0, 'B'},
      {"latency", required_argument, 0, 'l'},
      {"timeout", required_argument, 0, 't'},
      {"output", optional_argument, 0, 'o'},
      {"export-json", required_argument, 0, 'j'},
      {"import-json", required_argument, 0, 'i'},
      {"skip-version-check", no_argument, 0, 0},
      {"list", no_argument, 0, 0},
      {"list-embedded", no_argument, 0, 0},
      {"version", no_argument, 0, 'V'},
      {"help", no_argument, 0, 'h'},
      {0, 0, 0, 0}};

  int option_index = 0;
  int opt;
  while ((opt = getopt_long(argc, argv, ":p:abBl:t:o::j:i:Vh", long_options,
                            &option_index)) != -1) {
    switch (opt) {
      case 0:
        if (strcmp(long_options[option_index].name, "skip-version-check") == 0) {
          skip_version_check = true;
        } else if (strcmp(long_options[option_index].name, "list") == 0) {
          list_only = true;
        } else if (strcmp(long_options[option_index].name, "list-embedded") == 0) {
          list_embedded = true;
        }
        break;
      case 'V':
        print_tool_version("rgwtrace");
        exit(0);
      case 'a':
        trace_all = true;
        break;
      case 'b':
        probe_mode = RGW_PROBE_BG;
        break;
      case 'B':
        probe_mode = RGW_PROBE_FG | RGW_PROBE_BG;
        break;
      case 'l':
        if (!parse_uint64(optarg, &threshold_ms)) {
          cerr << "Invalid latency threshold: " << optarg << endl;
          return -1;
        }
        break;
      case 't': {
        uint64_t val = 0;
        if (!parse_uint64(optarg, &val) || val == 0 ||
            val > static_cast<uint64_t>(INT_MAX)) {
          cerr << "Invalid timeout value. Must be a positive integer." << endl;
          return -1;
        }
        timeout_sec = static_cast<int>(val);
        break;
      }
      case 'o':
        csv_enabled = true;
        if (optarg != nullptr && optarg[0] != '\0') {
          csv_output_file = optarg;
        } else if (optind < argc && argv[optind][0] != '-') {
          csv_output_file = argv[optind++];
        } else {
          csv_output_file = "rgwtrace_events.csv";
        }
        break;
      case 'j':
        export_json = true;
        json_output_file = optarg;
        break;
      case 'i':
        import_json = true;
        json_input_file = optarg;
        break;
      case 'p': {
        std::string arg(optarg);
        if (arg.empty()) {
          cerr << "Invalid PID value: " << arg << endl;
          return -1;
        }
        size_t pos = 0;
        while (true) {
          size_t comma = arg.find(',', pos);
          std::string token = (comma == std::string::npos)
                                  ? arg.substr(pos)
                                  : arg.substr(pos, comma - pos);
          uint64_t val = 0;
          if (!parse_uint64(token, &val) || val == 0 ||
              val > static_cast<uint64_t>(INT_MAX)) {
            cerr << "Invalid PID value: " << token << endl;
            return -1;
          }
          process_ids.insert(static_cast<int>(val));
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
        break;
      }
      case 'h':
        print_usage(argv[0]);
        exit(0);
      case '?':
        cerr << "Unknown option." << endl;
        print_usage(argv[0]);
        return -1;
      case ':':
        cerr << "Missing argument for option -" << static_cast<char>(optopt) << endl;
        return -1;
    }
  }
  if (optind < argc) {
    cerr << "Unexpected argument: " << argv[optind] << endl;
    print_usage(argv[0]);
    return -1;
  }
  return 0;
}

static void fill_map_hprobes(const std::string &mod_path,
                             DwarfParser &dwarfparser,
                             struct bpf_map *hprobes) {
  std::string mod_basename = get_basename(mod_path);
  auto it_mod = dwarfparser.mod_func2vf.find(mod_basename);
  if (it_mod == dwarfparser.mod_func2vf.end()) return;

  for (const auto &[funcname, vfs] : it_mod->second) {
    int key_idx = find_func_base_id(funcname);
    if (key_idx < 0) continue;
    for (const auto &vf : vfs) {
      struct VarField_Kernel vfk = {};
      vfk.varloc = vf.varloc;
      int nfields = static_cast<int>(vf.fields.size());
      if (nfields > 10) {
        cerr << "Warning: truncating fields for " << funcname << " from "
             << nfields << " to 10" << endl;
        nfields = 10;
      }
      vfk.size = nfields;
      for (int i = 0; i < nfields; ++i) {
        vfk.fields[i] = vf.fields[i];
      }
      bpf_map__update_elem(hprobes, &key_idx, sizeof(key_idx), &vfk,
                           sizeof(vfk), 0);
      ++key_idx;
    }
  }
}

struct AttachSpec {
  const char *func;
  int mode;
  bool is_retprobe;
  bool required;
  struct bpf_program *(*get_prog)(struct rgwtrace_bpf *skel);
};

static const AttachSpec ATTACH_LIST[] = {
    {"req_state::req_state", RGW_PROBE_FG, false, true,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_req_state_ctor; }},
    {"Strategy::apply", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_auth_apply; }},
    {"rgw_process_authenticated", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_process_authenticated; }},
    {"rate_limit", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_rate_limit; }},
    {"RadosWriter::drain", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_writer_drain; }},
    {"end_header", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_end_header; }},
    {"rgw_log_op", RGW_PROBE_FG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_log_op; }},
    {"req_state::~req_state", RGW_PROBE_FG, false, true,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_req_state_dtor; }},
    {"RGWGC::process", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_gc_process_enter; }},
    {"RGWGC::process", RGW_PROBE_BG, true, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uretprobe_gc_process_exit; }},
    {"cls_refcount_put", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_cls_refcount_put; }},
    {"cls_rgw_lc_set_entry", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_lc_set_entry; }},
    {"cls_rgw_lc_rm_entry", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_lc_rm_entry; }},
    {"RGWReshard::process_entry", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_reshard_enter; }},
    {"RGWReshard::process_entry", RGW_PROBE_BG, true, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uretprobe_reshard_exit; }},
    {"RGWObjectExpirer::garbage_single_object", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_objexp_enter; }},
    {"RGWObjectExpirer::garbage_single_object", RGW_PROBE_BG, true, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uretprobe_objexp_exit; }},
    {"RGWOwnerStatsCache::sync_bucket", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_quota_sync_enter; }},
    {"RGWOwnerStatsCache::sync_bucket", RGW_PROBE_BG, true, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uretprobe_quota_sync_exit; }},
    {"RGWRados::cls_obj_usage_log_add", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_usage_flush_enter; }},
    {"RGWRados::cls_obj_usage_log_add", RGW_PROBE_BG, true, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uretprobe_usage_flush_exit; }},
    {"RGWPubSubEndpoint::create", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_notif_batch_enter; }},
    {"cls_2pc_queue_remove_entries", RGW_PROBE_BG, false, false,
     [](struct rgwtrace_bpf *s) { return s->progs.uprobe_notif_batch_done; }},
};

static int attach_probe_spec(
    struct rgwtrace_bpf *skel,
    DwarfParser &dp,
    const std::string &path,
    int process_id,
    const AttachSpec &spec,
    std::vector<std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>> &links) {
  std::string path_basename = get_basename(path);
  auto it_mod = dp.mod_func2pc.find(path_basename);
  if (it_mod == dp.mod_func2pc.end()) return -1;
  auto it_pc = it_mod->second.find(spec.func);
  if (it_pc == it_mod->second.end() || it_pc->second == 0) {
    cerr << "Warning: func_addr missing or zero for " << spec.func
         << " in " << path << ", skipping uprobe" << endl;
    return -1;
  }

  std::string attach_path =
      (process_id == -1) ? path : proc_root_path(process_id, path);
  struct bpf_link *ulink = bpf_program__attach_uprobe(
      spec.get_prog(skel), spec.is_retprobe, process_id, attach_path.c_str(),
      it_pc->second);
  const char *kind = spec.is_retprobe ? "uretprobe" : "uprobe";
  std::string scope = (process_id == -1)
                          ? "all processes"
                          : ("PID " + std::to_string(process_id));
  if (!ulink) {
    int err = -errno;
    cerr << "Warning: failed to attach " << kind << " to " << spec.func
         << " for " << scope << ": " << strerror(-err) << endl;
    return err;
  }

  links.emplace_back(ulink, &bpf_link__destroy);
  clog << kind << " " << spec.func << " attached to " << scope << endl;
  return 0;
}

struct TraceTarget {
  std::set<int> pids;
  std::string rgw_path;
};

static int run_list() {
  if (geteuid() != 0) {
    cout << "Warning: Running without root privileges. Containerized status of radosgw processes owned by other users may not be accurately detected."
         << endl << endl;
  }
  auto processes = discover_radosgw_processes();
  if (processes.empty()) {
    cout << "No active radosgw processes detected on the host." << endl;
    return 0;
  }
  annotate_traceability(processes);
  cout << "Detected " << processes.size() << " active radosgw process(es) on the host:" << endl;
  print_discovered_rgws(processes, /*show_traceable=*/true);
  return 0;
}

static int select_all_traceable_rgws() {
  if (!process_ids.empty()) {
    cerr << "Error: -a/--all cannot be combined with -p" << endl;
    return 1;
  }
  if (export_json || import_json) {
    cerr << "Error: -a/--all cannot be combined with -j or -i" << endl;
    return 1;
  }
  if (geteuid() != 0) {
    cerr << "Warning: not running as root; containerized radosgw processes may be missed or show as untraceable."
         << endl;
  }

  auto processes = discover_radosgw_processes();
  if (processes.empty()) {
    cerr << "No active radosgw processes detected on the host." << endl;
    return 1;
  }
  annotate_traceability(processes);

  std::vector<RgwProcessInfo> traceable;
  for (const auto &p : processes) {
    if (p.traceable == "yes" && !p.build_id.empty()) {
      traceable.push_back(p);
    }
  }
  if (traceable.empty()) {
    cerr << "Error: none of the " << processes.size()
         << " radosgw process(es) are traceable with this rgwtrace's embedded DWARF data."
         << endl;
    print_discovered_rgws(processes, /*show_traceable=*/true);
    return 1;
  }

  const std::string &build_id = traceable.front().build_id;
  for (const auto &p : traceable) {
    if (p.build_id != build_id) {
      cerr << "Error: traceable radosgw processes span more than one build; -a cannot trace multiple builds in one run."
           << endl;
      print_discovered_rgws(traceable, /*show_traceable=*/true);
      return 1;
    }
  }

  for (const auto &p : traceable) process_ids.insert(p.pid);
  cout << "Tracing " << process_ids.size()
       << " radosgw process(es) selected by -a:" << endl;
  print_discovered_rgws(traceable, /*show_traceable=*/true);
  return 0;
}

static int resolve_trace_targets(TraceTarget &target) {
  if (trace_all && select_all_traceable_rgws() != 0) return 1;

  for (int pid : process_ids) {
    std::string proc_path = "/proc/" + std::to_string(pid);
    if (access(proc_path.c_str(), F_OK) != 0) {
      cerr << "Error: Process ID " << pid << " does not exist" << endl;
      return 1;
    }
  }

  if (!process_ids.empty()) {
    int first_pid = *process_ids.begin();
    target.rgw_path = get_exe_path_for_pid(first_pid);
    if (target.rgw_path.empty()) {
      cerr << "Error: Could not read /proc/" << first_pid << "/exe" << endl;
      return 1;
    }
    if (get_basename(target.rgw_path) != "radosgw") {
      cerr << "Error: Process ID " << first_pid << " is not running radosgw"
           << " (found: " << target.rgw_path << ")" << endl;
      return 1;
    }
    if (process_ids.size() > 1) {
      std::string first_build_id =
          get_elf_build_id(proc_root_path(first_pid, target.rgw_path));
      if (first_build_id.empty()) {
        cerr << "Error: could not read ELF build-id for PID " << first_pid
             << "; cannot verify that explicit -p PIDs share the same build."
             << endl;
        return 1;
      }
      for (auto it = std::next(process_ids.begin()); it != process_ids.end();
           ++it) {
        std::string pid_exe = get_exe_path_for_pid(*it);
        if (pid_exe.empty() || pid_exe != target.rgw_path) {
          cerr << "Error: Process ID " << *it
               << " is running a different executable"
               << " (expected " << target.rgw_path << ", got " << pid_exe
               << ")" << endl;
          return 1;
        }
        std::string pid_build_id = get_elf_build_id(proc_root_path(*it, pid_exe));
        if (pid_build_id.empty()) {
          cerr << "Error: could not read ELF build-id for PID " << *it
               << "; cannot verify that explicit -p PIDs share the same build."
               << endl;
          return 1;
        }
        if (pid_build_id != first_build_id) {
          cerr << "Error: Process ID " << *it << " has a different build-id"
               << " than PID " << first_pid
               << "; -p cannot trace multiple builds in one run." << endl;
          return 1;
        }
      }
    }
  } else {
    target.rgw_path = find_executable_path("radosgw");
    auto processes = discover_radosgw_processes();
    if (target.rgw_path.empty()) {
      if (!processes.empty()) {
        cerr << "Error: no radosgw binary found on the host, but "
             << processes.size()
             << " running radosgw process(es) were detected. Use -p <pid>." << endl;
        print_discovered_rgws(processes);
      } else {
        cerr << "Error: no radosgw binary found on the host and no running radosgw processes detected."
             << endl;
      }
      return 1;
    }
    std::vector<RgwProcessInfo> host_processes;
    for (const auto &p : processes) {
      if (!p.is_container) host_processes.push_back(p);
    }
    if (host_processes.empty()) {
      cout << "Warning: No active radosgw processes detected on the host." << endl;
    } else {
      cout << "Detected active radosgw process(es) on the host:" << endl;
      print_discovered_rgws(host_processes);
      cout << endl;
    }
  }

  target.pids = process_ids;
  cout << "Tracing radosgw at: " << target.rgw_path << endl;
  return 0;
}

static std::string run_cmd_first_line(const std::string &cmd) {
  FILE *pipe = popen(cmd.c_str(), "r");
  if (!pipe) return "";
  char buf[256];
  std::string out;
  if (fgets(buf, sizeof(buf), pipe) != nullptr) {
    out = buf;
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) {
      out.pop_back();
    }
  }
  int rc = pclose(pipe);
  if (rc != 0) return "";
  return out;
}

static std::string get_target_package_version(const TraceTarget &target) {
  if (!target.pids.empty()) {
    int pid = *target.pids.begin();
    std::string self_ns = get_mnt_ns(getpid());
    std::string proc_ns = get_mnt_ns(pid);
    if (self_ns.empty() || proc_ns.empty()) {
      return "unknown";
    }
    if (self_ns != proc_ns) {
      std::string root = "/proc/" + std::to_string(pid) + "/root";
      std::string dpkg_dir = root + "/var/lib/dpkg";
      if (access("/usr/bin/dpkg-query", X_OK) == 0 &&
          access((dpkg_dir + "/status").c_str(), R_OK) == 0) {
        for (const char *pkg : {"radosgw", "ceph-common"}) {
          std::string cmd = "dpkg-query --admindir=" + dpkg_dir +
                            " -W -f='${Version}' " + pkg + " 2>/dev/null";
          std::string ver = run_cmd_first_line(cmd);
          if (!ver.empty()) return ver;
        }
      }
      std::string rpm_dir = root + "/var/lib/rpm";
      if (access("/usr/bin/rpm", X_OK) == 0 &&
          access(rpm_dir.c_str(), R_OK) == 0) {
        for (const char *pkg : {"ceph-radosgw", "ceph-common"}) {
          std::string cmd = "rpm --dbpath=" + rpm_dir + " -q " + pkg +
                            " --queryformat '%{EPOCH}:%{VERSION}-%{RELEASE}' 2>/dev/null";
          std::string ver = run_cmd_first_line(cmd);
          if (!ver.empty() && ver.find("not installed") == std::string::npos) {
            return ver;
          }
        }
      }
      std::string build_id = get_elf_build_id(proc_root_path(pid, target.rgw_path));
      std::string matched;
      if (!build_id.empty() &&
          DwarfParser::is_embedded_traceable(
              {{get_basename(target.rgw_path), build_id}}, "rgwtrace",
              &matched) &&
          !matched.empty()) {
        return matched;
      }
      return "unknown";
    }
  }
  return get_package_version(target.rgw_path);
}

static int load_dwarf_data(DwarfParser &dwarfparser, const TraceTarget &target) {
  if (!export_json) {
    bool has_deleted = false;
    if (target.pids.empty()) {
      has_deleted = check_executable_deleted(-1, "radosgw");
    } else {
      for (int pid : target.pids) {
        if (check_executable_deleted(pid, "radosgw")) {
          has_deleted = true;
          break;
        }
      }
    }
    if (has_deleted) {
      cerr << "Warning: Found radosgw processes running with deleted/old executables." << endl;
      return 1;
    }
  }

  if (import_json) {
    std::string version;
    if (skip_version_check) {
      clog << "Skipping version check as requested" << endl;
    } else {
      version = get_target_package_version(target);
      if (version == "unknown") {
        cerr << "Could not determine current package version for radosgw" << endl;
        return 1;
      }
      clog << "Current package version: " << version << endl;
    }
    if (!dwarfparser.import_from_json(json_input_file, version)) {
      cerr << "Failed to import dwarf data from " << json_input_file << endl;
      return 1;
    }
    clog << "Successfully imported dwarf data from " << json_input_file << endl;
  } else {
    std::string buildid_path = target.rgw_path;
    if (!target.pids.empty()) {
      buildid_path = proc_root_path(*target.pids.begin(), target.rgw_path);
    }
    std::string build_id = get_elf_build_id(buildid_path);
    if (!export_json && !build_id.empty() &&
        dwarfparser.import_from_embedded(
            {{get_basename(target.rgw_path), build_id}}, "rgwtrace")) {
      // Loaded embedded DWARF data.
    } else {
      clog << "Start to parse dwarf info" << endl;
      dwarfparser.add_module(buildid_path);
      dwarfparser.parse();
    }
  }
  return 0;
}

static int do_export_json(DwarfParser &dwarfparser, const TraceTarget &target) {
  std::string mod_name = get_basename(target.rgw_path);
  auto it_mod = dwarfparser.mod_func2pc.find(mod_name);
  bool has_probe = false;
  if (it_mod != dwarfparser.mod_func2pc.end()) {
    for (const auto &[func, pc] : it_mod->second) {
      if (pc != 0) {
        has_probe = true;
        break;
      }
    }
  }
  if (!has_probe) {
    cerr << "Error: no probe symbols resolved from " << target.rgw_path
         << " (missing debuginfo?)" << endl;
    return 1;
  }

  std::string version = get_target_package_version(target);
  if (version != "unknown") {
    clog << "Detected package version: " << version << endl;
  } else {
    clog << "Could not determine package version for radosgw, using 'unknown'" << endl;
  }

  {
    std::ofstream probe(json_output_file, std::ios::out | std::ios::trunc);
    if (!probe.is_open()) {
      cerr << "Error: cannot open output file " << json_output_file
           << " for writing" << endl;
      return 1;
    }
  }
  dwarfparser.export_to_json(json_output_file, version);
  struct stat st {};
  if (stat(json_output_file.c_str(), &st) != 0 || st.st_size == 0) {
    cerr << "Error: failed to write DWARF data to " << json_output_file << endl;
    return 1;
  }
  clog << "Dwarf parsing data exported to " << json_output_file << endl;
  return 0;
}

static void close_csv() {
  if (csv_fp != nullptr) {
    fflush(csv_fp);
    fclose(csv_fp);
    csv_fp = nullptr;
  }
}

static int run_tracer(DwarfParser &dwarfparser, const TraceTarget &target) {
  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
  libbpf_set_print(libbpf_print_fn);

  std::unique_ptr<rgwtrace_bpf, decltype(&rgwtrace_bpf__destroy)> skel(
      rgwtrace_bpf__open(), rgwtrace_bpf__destroy);
  if (!skel) {
    cerr << "Failed to open BPF skeleton" << endl;
    return 1;
  }

  if (threshold_ms > 0) {
    skel->rodata->LATENCY_THRESHOLD_NS = threshold_ms * 1000000ULL;
    clog << "Using in-kernel latency threshold: " << threshold_ms << " ms ("
         << skel->rodata->LATENCY_THRESHOLD_NS << " ns)" << endl;
  }

  uint32_t lru_entries = calc_osd_lru_map_entries(libbpf_num_possible_cpus());
  if (bpf_map__set_max_entries(skel->maps.ops, lru_entries) != 0 ||
      bpf_map__set_max_entries(skel->maps.bg_ops, lru_entries) != 0) {
    cerr << "Failed to resize LRU maps to " << lru_entries << endl;
    return 1;
  }

  int load_ret = rgwtrace_bpf__load(skel.get());
  if (load_ret) {
    cerr << "Failed to load BPF skeleton: " << load_ret << endl;
    return 1;
  }

  fill_map_hprobes(target.rgw_path, dwarfparser, skel->maps.hprobes);
  rb_drops_fd = bpf_map__fd(skel->maps.rb_drops);

  std::vector<std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>> links;
  for (const auto &spec : ATTACH_LIST) {
    if ((probe_mode & spec.mode) == 0) continue;
    bool ok = true;
    if (target.pids.empty()) {
      if (attach_probe_spec(skel.get(), dwarfparser, target.rgw_path, -1,
                            spec, links) != 0) {
        ok = false;
      }
    } else {
      for (int pid : target.pids) {
        if (attach_probe_spec(skel.get(), dwarfparser, target.rgw_path, pid,
                              spec, links) != 0) {
          ok = false;
        }
      }
    }
    if (!ok && spec.required) {
      cerr << "Error: required probe " << spec.func
           << " failed to attach to " << target.rgw_path << endl;
      return 1;
    }
  }
  if (links.empty()) {
    cerr << "Error: no probes attached to " << target.rgw_path << endl;
    return 1;
  }

  if (csv_enabled) {
    csv_fp = fopen(csv_output_file.c_str(), "w");
    if (!csv_fp) {
      cerr << "Error: failed to open CSV output file " << csv_output_file
           << ": " << strerror(errno) << endl;
      return 1;
    }
    if (probe_mode == RGW_PROBE_BG) {
      fprintf(csv_fp, "pid,tid,activity,items,ret,lat_us,target\n");
    } else {
      fprintf(csv_fp,
              "pid,req,method,op,status,size,sched_us,auth_us,perm_us,data_us,exec_us,resp_us,total_us,bucket,target\n");
    }
    fflush(csv_fp);
  }

  std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> rb(
      ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, nullptr, nullptr),
      ring_buffer__free);
  if (!rb) {
    cerr << "Error: failed to setup ring buffer" << endl;
    close_csv();
    return 1;
  }

  setvbuf(stdout, nullptr, _IOLBF, 0);
  signal(SIGINT, signal_handler);
  signal(SIGTERM, signal_handler);

  if (timeout_sec > 0) {
    signal(SIGALRM, signal_handler);
    alarm(timeout_sec);
    cout << "Execution timeout set to " << timeout_sec << " seconds." << endl;
  } else {
    cout << "No execution timeout set (unlimited)." << endl;
  }

  int ret = 0;
  while (!stop_requested && (!timeout_occurred || timeout_sec == -1)) {
    ret = ring_buffer__consume(rb.get());
    if (ret < 0) {
      if (ret == -EINTR) continue;
      break;
    }
    if (ret == 0) {
      usleep(RINGBUF_DRAIN_INTERVAL_MS * 1000);
    }
  }
  if (ret >= 0 || ret == -EINTR) {
    ring_buffer__consume(rb.get());
  }

  if (timeout_occurred) {
    cerr << "Timeout occurred. Exiting." << endl;
  } else if (stop_requested) {
    cerr << "Interrupted. Exiting." << endl;
  } else if (ret < 0) {
    cerr << "Ring buffer consume failed: " << ret << endl;
  }

  report_ringbuf_drops();
  close_csv();
  return (timeout_occurred || stop_requested) ? 0 : 1;
}

int main(int argc, char **argv) {
  if (parse_args(argc, argv) < 0) return 1;

  if (list_embedded) {
    DwarfParser::list_embedded_versions("rgwtrace");
    return 0;
  }
  if (list_only) return run_list();

  TraceTarget target;
  if (resolve_trace_targets(target) != 0) return 1;

  DwarfParser dwarfparser(build_rgw_probes(), probe_units);
  if (load_dwarf_data(dwarfparser, target) != 0) return 1;

  if (export_json) return do_export_json(dwarfparser, target);

  return run_tracer(dwarfparser, target);
}
