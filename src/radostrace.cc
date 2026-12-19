//Main purpose for this client tracing
//observe the client <-> osds latency for each request.

#include <bpf/libbpf.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <sys/resource.h>
#include <time.h>
#include <signal.h>
#include <bits/stdc++.h>
#include <signal.h>
#include <unistd.h>

#include <cassert>
#include <cstring>
#include <ctime>
#include <iostream>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>
#include <fstream>
#include <dlfcn.h>
#include <link.h>
#include <dirent.h>
#include <ctype.h>

#include "radostrace.skel.h"

extern "C" {
#include <fcntl.h>
#include <unistd.h>
}

#include "bpf_ceph_types.h"
#include "dwarf_parser.h"
#include "version_utils.h"
#include "utils.h"

#define MAX(x, y) (((x) > (y)) ? (x) : (y))
#define MIN(x, y) (((x) < (y)) ? (x) : (y))
using namespace std;

typedef std::map<std::string, int> func_id_t;

std::vector<std::string> probe_units = {"Objecter.cc"};

func_id_t func_id = {
      {"Objecter::_send_op", 0},
      {"Objecter::_finish_op", 20}

};


DwarfParser::probes_t rados_probes = {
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
        //{"op", "ops", "m_holder", "m_start", "op", "op", "v"}}},
        //{"op", "ops", "m_holder", "m_start", "op", "extent", "offset", "v"},
        //{"op", "ops", "m_holder", "m_start", "op", "extent", "length", "v"}}},

      {"Objecter::_finish_op", 
       {{"op", "tid"},
	{"this", "monc", "global_id"},
	{"op", "target", "osd"}}}
};

volatile sig_atomic_t timeout_occurred = 0;
volatile sig_atomic_t got_sigint = 0;

// CSV Output
bool export_csv = false;
bool csv_stdout = false;
static bool csv_headers_printed = false;
static FILE* csv_fp = nullptr;
std::string csv_output_file = "radostrace_events.csv";

const char * ceph_osd_op_str(int opc) {
    const char *op_str = NULL;
#define GENERATE_CASE_ENTRY(op, opcode, str)	case CEPH_OSD_OP_##op: op_str=str; break;
    switch (opc) {
    __CEPH_FORALL_OSD_OPS(GENERATE_CASE_ENTRY)
    }
    return op_str;
}

void signal_handler(int signum){
  if (signum == SIGINT || signum == SIGTERM) {
      got_sigint = 1;
  }
}

void timeout_handler(int signum) {
    if (signum == SIGALRM) {
        timeout_occurred = 1;
    }
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
  if (level == LIBBPF_DEBUG) return 0;
  return vfprintf(stderr, format, args);
}

int attach_uprobe(struct bpf_program *prog,
                  DwarfParser &dp,
                  const std::string &path,
                  const std::string &funcname,
                  int process_id = -1) {

  std::string pid_path = path;
  if (process_id != -1) {
    pid_path = "/proc/" + std::to_string(process_id) + "/root" + path;
  }

  std::string path_basename = get_basename(path);
  auto &func2pc = dp.mod_func2pc[path_basename];
  size_t func_addr = func2pc[funcname];
  if (func_addr == 0) {
    cerr << "Warning: func_addr is zero for " << funcname << " in " << path << ", skipping uprobe" << endl;
    return -1;
  }
  struct bpf_link *ulink = bpf_program__attach_uprobe(
      prog,
      false /* not uretprobe */,
      process_id,  // Use the specified process ID
      pid_path.c_str(), func_addr);
  if (!ulink) {
    int err = -errno;
    cerr << "Failed to attach uprobe to " << funcname << ": "
         << strerror(-err) << endl;
    return err;
  }

  if (process_id > 0) {
    clog << "uprobe " << funcname << " attached to process " << process_id << endl;
  } else {
    clog << "uprobe " << funcname << " attached to all processes" << endl;
  }
  return 0;
}

int digitnum(int x) {
  int cnt = 1;
  while(x / 10) {
    cnt++;
    x /= 10;
  }
  return cnt;
}

static void print_radostrace_csv_header(FILE *fp) {
    if (!fp || csv_headers_printed)
        return;
    fprintf(fp, "pid,client,tid,pool,pg,acting,WR,size,latency,Complete,object,ops,offset,length\n");
    csv_headers_printed = true;
    fflush(fp);
}

static int print_event(const struct client_op_v *op_v, bool complete) {
    std::stringstream ss;
    ss << std::hex << op_v->m_seed;
    std::string pgid(ss.str());

    // Properly Escape CSV Characters
    auto csv_escape = [](const std::string& in) -> std::string {
        bool need_quotes = false;
        for (char c : in) {
            if (c == ',' || c == '"' || c == '\n' || c == '\r') {
                need_quotes = true;
                break;
            }
        }
        if (!need_quotes) return in;
        std::string out;
        out.reserve(in.size() + 2);
        out.push_back('"');
        for (char c : in) {
            if (c == '"') out.push_back('"');
            out.push_back(c);
        }
        out.push_back('"');
        return out;
    };

    // Define field widths based on actual data
    struct FieldWidths {
        int pid = 8;
        int client = 7;
        int tid = 7;
        int pool = 5;
        int pg = 3;
        int acting = 15;
        int wr = 3;
        int size = 8;
        int latency = 8;
    };
    
    static FieldWidths widths;
    static bool firsttime = true;
    
    // Compile acting OSD list
    std::stringstream acting_osd_list;
    acting_osd_list << "[";
    {
        bool first = true;
        for (int i = 0; i < MAX_ACTING; ++i) {
            if (op_v->acting[i] < 0) break;
            if (!first) acting_osd_list << ",";
            acting_osd_list << op_v->acting[i];
            first = false;
        }
        acting_osd_list << "]";
    }
    std::string acting_str = acting_osd_list.str();

    // Compile Ops list
    std::stringstream ops_list;
    bool print_offset_length = false;
    ops_list << "[";
    __u32 shown_ops = op_v->ops_size < MAX_CLIENT_OPS ? op_v->ops_size
                                                      : MAX_CLIENT_OPS;
    for (__u32 i = 0; i < shown_ops; ++i) {
        if (i) ops_list << " ";
        if (ceph_osd_op_extent(op_v->ops[i])) {
            ops_list << ceph_osd_op_str(op_v->ops[i]);
            print_offset_length = true;
        } else if (ceph_osd_op_call(op_v->ops[i])) {
            ops_list << "call(" << op_v->cls_ops[i].cls_name
                   << "." << op_v->cls_ops[i].method_name << ")";
        } else {
            ops_list << ceph_osd_op_str(op_v->ops[i]);
        }
    }
    if (op_v->ops_size > shown_ops) {
        if (shown_ops) ops_list << " ";
        ops_list << "...+" << (op_v->ops_size - shown_ops);
    }
    ops_list << "]";
    std::string ops_str = ops_list.str();

    uint64_t latency_us =
        (op_v->finish_stamp >= op_v->sent_stamp)
            ? (op_v->finish_stamp - op_v->sent_stamp) / 1000
            : 0;
    std::string wr_str = (op_v->rw & CEPH_OSD_FLAG_WRITE) ? "W" : "R";

    // CSV output
    if (export_csv) {
        // Open CSV file or use stdout
        if (!csv_fp) {
            if (csv_stdout) {
                csv_fp = stdout;
                setvbuf(stdout, NULL, _IOLBF, 0);
            } else {
                csv_fp = fopen(csv_output_file.c_str(), "w");
                if (!csv_fp) {
                    perror("fopen for CSV output failure");
                    export_csv = false; // disable CSV output on failure
                }
            }
        }
        // Print CSV Headers
        print_radostrace_csv_header(csv_fp);

        std::string offset_field = print_offset_length ? std::to_string(op_v->offset) : "";
        std::string length_field = print_offset_length ? std::to_string(op_v->length) : "";

        if (csv_fp) {
            fprintf(csv_fp,
               "%u,%llu,%llu,%llu,%s,%s,%s,%llu,%llu,%d,%s,%s,%s,%s\n",
                static_cast<unsigned>(op_v->pid),
                static_cast<unsigned long long>(op_v->cid),
                static_cast<unsigned long long>(op_v->tid),
                static_cast<unsigned long long>(op_v->m_pool),
                pgid.c_str(),
                csv_escape(acting_str).c_str(),
                wr_str.c_str(),
                static_cast<unsigned long long>(op_v->length),
                static_cast<unsigned long long>(latency_us),
                complete ? 1 : 0,
                csv_escape(op_v->object_name).c_str(),
                csv_escape(ops_str).c_str(),
                csv_escape(offset_field).c_str(),
                csv_escape(length_field).c_str());

            fflush(csv_fp); // Flush file to disk / stdout
        }

        if (csv_stdout) {
            return 0; // Pure CSV streaming on stdout: suppress human-readable table
        }
    }

    // Standard output
    if (firsttime) {
        // Calculate field widths based on actual data from first event
        widths.pid = MAX(8, static_cast<int>(std::to_string(op_v->pid).length()));
        widths.client = MAX(7, static_cast<int>(std::to_string(op_v->cid).length()));
        widths.tid = MAX(7, static_cast<int>(std::to_string(op_v->tid).length()));
        widths.pool = MAX(5, static_cast<int>(std::to_string(op_v->m_pool).length()));
        widths.pg = MAX(3, static_cast<int>(pgid.length()));
        widths.acting = MAX(15, static_cast<int>(acting_str.length()));
        widths.wr = 3;
        widths.size = MAX(8, static_cast<int>(std::to_string(op_v->length).length()));
        widths.latency = MAX(8, static_cast<int>(std::to_string(latency_us).length()));
        
        // Print header using calculated widths
        printf("%*s %*s %*s %*s %*s %*s %*s %*s %*s %10s%s\n",
               widths.pid, "pid",
               widths.client, "client",
               widths.tid, "tid",
               widths.pool, "pool",
               widths.pg, "pg",
               widths.acting, "acting",
               widths.wr, "WR",
               widths.size, "size",
               widths.latency, "latency", "Complete",
               "     object[ops]");
        
        firsttime = false;
    }

    // Format output using calculated widths with explicit spaces between columns
    // so wider later values never fuse together.
    printf("%*u %*llu %*llu %*llu %*s %*s %*s %*llu %*llu %10d",
           widths.pid, static_cast<unsigned>(op_v->pid),
           widths.client, static_cast<unsigned long long>(op_v->cid),
           widths.tid, static_cast<unsigned long long>(op_v->tid),
           widths.pool, static_cast<unsigned long long>(op_v->m_pool),
           widths.pg, pgid.c_str(),
           widths.acting, acting_str.c_str(),
           widths.wr, wr_str.c_str(),
           widths.size, static_cast<unsigned long long>(op_v->length),
           widths.latency, static_cast<unsigned long long>(latency_us),
           complete ? 1 : 0);

    // Object name and operations (no fixed width needed)
    printf("     %s ", op_v->object_name);
    printf("%s", ops_str.c_str());

    if (print_offset_length) {
        printf("[%llu, %llu]\n",
               static_cast<unsigned long long>(op_v->offset),
               static_cast<unsigned long long>(op_v->length));
    } else {
        printf("\n");
    }

    return 0;
}

static int handle_event(void *ctx, void *data, size_t size) {
    (void)ctx;
    (void)size;
    return print_event((const struct client_op_v *)data, true);
}

// Print every op still in the BPF ops map as an incomplete row (Complete=0),
// with latency measured up to now.  Entries with sent_stamp == 0 are being
// filled in by uprobe_send_op and are skipped.
static int report_hung_ops(struct radostrace_bpf *skel) {
    struct timespec now;
    if (clock_gettime(CLOCK_BOOTTIME, &now) != 0) {
        perror("clock_gettime(CLOCK_BOOTTIME)");
        return -1;
    }

    __u64 now_ns = (__u64)now.tv_sec * 1000000000ULL + now.tv_nsec;
    struct client_op_k current_key, next_key;
    struct client_op_k *key_ptr = NULL;
    struct client_op_v op;
    int found = 0;

    while (bpf_map__get_next_key(skel->maps.ops, key_ptr, &next_key,
                                 sizeof(next_key)) == 0) {
        if (bpf_map__lookup_elem(skel->maps.ops, &next_key, sizeof(next_key),
                                 &op, sizeof(op), 0) == 0 &&
            op.sent_stamp != 0) {
            op.finish_stamp = now_ns;
            print_event(&op, false);
            found++;
        }
        current_key = next_key;
        key_ptr = &current_key;
    }

    return found;
}

// One row of `--list` output: a client process that has libceph-common loaded.
struct CephClientInfo {
  int pid;
  std::string exe_path;
  bool is_container = false;
  std::string traceable = "unknown";  // "yes" / "no" / "unknown"
  std::string version = "unknown";    // authoritative only when traceable=="yes"
};

static std::string get_mnt_ns(int pid) {
  char buf[256];
  std::string p = "/proc/" + std::to_string(pid) + "/ns/mnt";
  ssize_t n = readlink(p.c_str(), buf, sizeof(buf) - 1);
  return n > 0 ? std::string(buf, n) : "";
}

// Discover client processes that have libceph-common loaded (i.e. the processes
// radostrace can attach to) and annotate each with container status, embedded-
// DWARF traceability, and Ceph version.  Mirrors osdtrace's --list.
std::vector<CephClientInfo> discover_ceph_clients() {
  std::vector<CephClientInfo> results;
  DIR *proc_dir = opendir("/proc");
  if (!proc_dir) {
    std::cerr << "Error: Could not open /proc directory" << std::endl;
    return results;
  }
  std::string self_ns = get_mnt_ns(getpid());

  struct dirent *entry;
  while ((entry = readdir(proc_dir)) != NULL) {
    if (entry->d_type != DT_DIR || !isdigit(entry->d_name[0]))
      continue;
    int pid = atoi(entry->d_name);
    if (pid <= 0)
      continue;

    // A process is a client iff it has libceph-common loaded; grab its path.
    std::string lib_path;
    std::ifstream maps("/proc/" + std::string(entry->d_name) + "/maps");
    std::string line;
    while (std::getline(maps, line)) {
      size_t slash = line.find('/');
      if (slash != std::string::npos &&
          line.find("libceph-common.so.2", slash) != std::string::npos) {
        lib_path = line.substr(slash);
        break;
      }
    }
    if (lib_path.empty())
      continue;

    CephClientInfo info;
    info.pid = pid;
    info.exe_path = get_exe_path_for_pid(pid);
    std::string ns = get_mnt_ns(pid);
    info.is_container = !self_ns.empty() && !ns.empty() && self_ns != ns;

    // Read the build-id through /proc/<pid>/root so containerized clients
    // resolve to the in-container library the uprobe would attach to.
    std::string bid = get_elf_build_id(
        "/proc/" + std::to_string(pid) + "/root" + lib_path);
    std::string matched;
    if (bid.empty()) {
      info.traceable = "unknown";  // couldn't read the build-id (usually non-root)
    } else if (DwarfParser::is_embedded_traceable(
                   {{"libceph-common.so.2", bid}}, "radostrace", &matched)) {
      info.traceable = "yes";
      if (!matched.empty()) info.version = matched;
    } else {
      info.traceable = "no";
      // Best-effort host package lookup for a native (non-container) client.
      if (!info.is_container) {
        std::string pkg = get_package_version(lib_path);
        if (!pkg.empty() && pkg != "unknown") info.version = pkg;
      }
    }
    results.push_back(info);
  }
  closedir(proc_dir);

  std::sort(results.begin(), results.end(),
            [](const CephClientInfo &a, const CephClientInfo &b) {
              return a.pid < b.pid;
            });
  return results;
}


int timeout = -1;
// How often userspace drains the BPF ring buffer.  Events are submitted with
// BPF_RB_NO_WAKEUP so the tracer, not the traced client, pays for delivery.
static const unsigned RINGBUF_DRAIN_INTERVAL_MS = 10;
bool export_json = false;
bool import_json = false;
bool skip_version_check = false;
bool list_clients_mode = false;
bool list_embedded_mode = false;
std::string json_output_file = "radostrace_dwarf.json";
std::string json_input_file;
int process_id = -1;  // Default to -1 (all processes)

static bool parse_positive_int(const std::string& str, int& out) {
  try {
    size_t pos = 0;
    int val = std::stoi(str, &pos);
    if (pos != str.size() || val <= 0) {
      return false;
    }
    out = val;
    return true;
  } catch (...) {
    return false;
  }
}

int parse_args(int argc, char **argv) {
  static struct option long_options[] = {
    {"timeout",            required_argument, 0, 't'},
    {"export-json",        optional_argument, 0, 'j'},
    {"import-json",        required_argument, 0, 'i'},
    {"output",             optional_argument, 0, 'o'},
    {"csv",                no_argument,       0, 'c'},
    {"pid",                required_argument, 0, 'p'},
    {"skip-version-check", no_argument,       0, 0},
    {"list",               no_argument,       0, 0},
    {"list-embedded",      no_argument,       0, 0},
    {"version",            no_argument,       0, 'V'},
    {"help",               no_argument,       0, 'h'},
    {0, 0, 0, 0}
  };

  int option_index = 0;
  int opt;
  bool csv_flag = false;
  bool output_file_flag = false;
  while ((opt = getopt_long(argc, argv, ":t:j::i:o::p:Vhc", long_options, &option_index)) != -1) {
    switch (opt) {
      case 0:
        if (strcmp(long_options[option_index].name, "skip-version-check") == 0) {
          skip_version_check = true;
        } else if (strcmp(long_options[option_index].name, "list") == 0) {
          list_clients_mode = true;
        } else if (strcmp(long_options[option_index].name, "list-embedded") == 0) {
          list_embedded_mode = true;
        }
        break;
      case 'c':
        export_csv = true;
        csv_stdout = true;
        csv_flag = true;
        break;
      case 't':
        if (!parse_positive_int(optarg, timeout)) {
          std::cerr << "Invalid timeout value. Must be a positive integer.\n";
          return -1;
        }
        break;
      case 'j':
        export_json = true;
        if (optarg) {
          json_output_file = optarg;
        } else if (optind < argc && argv[optind][0] != '-') {
          json_output_file = argv[optind++];
        }
        break;
      case 'i':
        import_json = true;
        json_input_file = optarg;
        break;
      case 'o':
        export_csv = true;
        if (optarg) {
          csv_output_file = optarg;
        } else if (optind < argc &&
                   (strcmp(argv[optind], "-") == 0 || argv[optind][0] != '-')) {
          csv_output_file = argv[optind++];
        }
        if (csv_output_file == "-") {
          csv_stdout = true;
        } else {
          output_file_flag = true;
        }
        break;
      case 'p':
        if (!parse_positive_int(optarg, process_id)) {
          std::cerr << "Invalid process ID. Must be a positive integer.\n";
          return -1;
        }
        break;
      case 'V':
        print_tool_version("radostrace");
        exit(0);
      case 'h':
        std::cout << "Usage: " << argv[0] << " [-t <timeout seconds>] [-j [filename]] [-i <filename>] [-o [filename]] [-p <pid>] [--csv] [--skip-version-check] [--list] [--list-embedded]\n";
        std::cout << "  -t, --timeout <seconds>    Set execution timeout in seconds\n";
        std::cout << "  -j, --export-json <file>   Export DWARF info to JSON (default: radostrace_dwarf.json)\n";
        std::cout << "  -i, --import-json <file>   Import DWARF info from JSON file\n";
        std::cout << "  -o, --output <file>        Export events data info to CSV (default: radostrace_events.csv)\n";
        std::cout << "  --csv                      Output trace events as CSV directly to stdout\n";
        std::cout << "  -p, --pid <pid>            Attach uprobes only to the specified process ID (Mandatory for container based process tracing)\n";
        std::cout << "  --skip-version-check       Skip version check when importing DWARF JSON (currently needed for containers)\n";
        std::cout << "  --list                     List client processes using libceph-common (PID, container, traceability, version), and exit\n";
        std::cout << "  --list-embedded            List the Ceph versions with DWARF data compiled into this binary, and exit\n";
        std::cout << "  -V, --version              Print version information and exit\n";
        std::cout << "  -h, --help                 Show this help message\n";
        exit(0);
      case ':':
        std::cerr << "Option -" << (char)optopt << " requires an argument\n";
        return -1;
      case '?':
      default:
        std::cerr << "Unknown option. Use -h or --help for usage.\n";
        return -1;
    }
  }
  if (optind < argc) {
    std::cerr << "Unexpected argument: " << argv[optind]
              << ". Use -h or --help for usage.\n";
    return -1;
  }
  if (csv_flag && output_file_flag) {
    std::cerr << "Error: --csv cannot be combined with -o <file> (use --csv or -o - for stdout)\n";
    return -1;
  }
  return 0;
}


int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IOLBF, 0);

  if (parse_args(argc, argv) != 0) {
    return 1;
  }

  if (list_embedded_mode) {
    DwarfParser::list_embedded_versions("radostrace");
    return 0;
  }

  if (list_clients_mode) {
    if (geteuid() != 0) {
      std::cout << "Warning: not running as root; processes owned by other users may be missed,"
                << " and Traceable/Ceph Version may show as unknown." << std::endl << std::endl;
    }
    auto clients = discover_ceph_clients();
    if (clients.empty()) {
      std::cout << "No client processes using libceph-common detected on the host." << std::endl;
    } else {
      std::cout << "Detected " << clients.size() << " client process(es) using libceph-common:" << std::endl;
      printf("  %-10s %-11s %-11s %-24s %s\n", "PID", "Container", "Traceable", "Ceph Version", "Executable Path");
      printf("  --------------------------------------------------------------------------------\n");
      for (const auto &c : clients) {
        printf("  %-10d %-11s %-11s %-24s %s\n", c.pid,
               c.is_container ? "yes" : "no", c.traceable.c_str(),
               c.version.c_str(), c.exe_path.empty() ? "unknown" : c.exe_path.c_str());
      }
      std::cout << std::endl
                << "Traceable: 'yes' means this radostrace has matching embedded DWARF data;"
                << " 'no' means it doesn't (export a DWARF JSON with -j on a matching host and"
                << " use -i); 'unknown' means a build-id couldn't be read (re-run as root)." << std::endl;
    }
    return 0;
  }

  // Validate process_id if specified
  if (process_id != -1) {
    std::string proc_path = "/proc/" + std::to_string(process_id);
    if (access(proc_path.c_str(), F_OK) != 0) {
      std::cerr << "Error: Process ID " << process_id << " does not exist" << std::endl;
      return 1;
    }
  }

  struct radostrace_bpf *skel;
  // long uprobe_offset;
  int ret = 0;
  struct ring_buffer *rb;

  DwarfParser dwarfparser(rados_probes, probe_units);
  // Layout facts the BPF program needs; must be registered before parse().
  dwarfparser.request_type_size("OSDOp");
  dwarfparser.request_member_offset("OSDOp", {"indata", "_carriage"});
  dwarfparser.request_member_offset("OSDOp", {"op", "extent", "offset"});
  dwarfparser.request_member_offset("OSDOp", {"op", "extent", "length"});
  dwarfparser.request_member_offset("OSDOp", {"op", "cls", "class_len"});
  dwarfparser.request_member_offset("OSDOp", {"op", "cls", "method_len"});

  // Use the new function to find library paths dynamically
  std::string librbd_path = find_library_path("librbd.so.1", process_id);
  std::string librados_path = find_library_path("librados.so.2", process_id);
  std::string libceph_common_path = find_library_path("libceph-common.so.2", process_id);

  if(librbd_path.empty() || librados_path.empty() || libceph_common_path.empty()) {
    cerr << "Error: Could not find one or more required Ceph libraries:" << endl;
    if (librbd_path.empty()) cerr << "  - librbd.so.1 not found" << endl;
    if (librados_path.empty()) cerr << "  - librados.so.2 not found" << endl;
    if (libceph_common_path.empty()) cerr << "  - libceph-common.so.2 not found" << endl;
    return 1;
  } else {
    clog << "Libraries to be traced: " << librbd_path << ", " << librados_path << ", " << libceph_common_path << endl;
  }

  // Same rationale as osdtrace: skip the deleted-library check when we are
  // exporting JSON, since the export path intentionally wants to parse the
  // newly-upgraded on-disk binaries.
  if (!export_json && check_library_deleted(process_id, "librados")) {
     cerr << "Error: librados library mismatch detected!" << endl;
     cerr << "The ceph package has been upgraded on disk, but one or more processes are still using the old version in memory." << endl;
     cerr << "Please restart the affected processes to pick up the new version." << endl;
     return 1;
   }

  std::string embedded_matched_version;

  if (import_json) {
      clog << "Importing DWARF info from " << json_input_file << endl;

      std::string version = "";

      if (skip_version_check) {
          clog << "Skipping version check as requested" << endl;
      } else {
          // Get version information from the primary library (librados) for comparison
          version = get_package_version(librados_path);
          if (version != "unknown") {
              clog << "Current package version: " << version << endl;
          } else {
              clog << "Could not determine current package version for librados2, exit" << endl;
              return 1;
          }
      }

      if (!dwarfparser.import_from_json(json_input_file, version)) {
          cerr << "Failed to import DWARF info from " << json_input_file << endl;
          return 1;
      }
  } else {
      // When -j is used to export JSON, force live parsing so the output reflects
      // the installed binary (not a re-dump of the embedded data the header came
      // from). Otherwise try embedded DWARF data first, keyed by the on-disk
      // ELF build-id of libceph-common.so.2.  That single build-id pins the
      // exact package build (all three libs ship from it), so the matcher
      // selects the right entry and loads whatever modules it carries.
      //
      // The library paths are reported as they appear inside the target's
      // mount namespace; for containerized rbd clients (podman / docker)
      // those paths don't exist on the host.  Read the build-id through
      // /proc/<pid>/root/ when a target PID is specified so the read sees
      // the same file the uprobe will attach to.
      auto bid_path = [](const std::string& p) -> std::string {
          if (process_id == -1) return p;
          return "/proc/" + std::to_string(process_id) + "/root" + p;
      };
      std::vector<std::pair<std::string, std::string>> rados_mods = {
          {get_basename(libceph_common_path),
              get_elf_build_id(bid_path(libceph_common_path))},
      };
      if (!export_json && dwarfparser.import_from_embedded(
              rados_mods, "radostrace", &embedded_matched_version)) {
          // Detailed match info already logged inside import_from_embedded.
      } else {
          clog << "Start to parse dwarf info" << endl;
          dwarfparser.add_module(librbd_path);
          dwarfparser.add_module(librados_path);
          dwarfparser.add_module(libceph_common_path);
          dwarfparser.parse();
      }

      // Export DWARF info to JSON if requested.  Live-parse path only (we
      // forced export_json off the embedded branch above), so resolve the
      // version string from the package manager — the squid gate's path.
      if (export_json) {
          clog << "Exporting DWARF info to " << json_output_file << endl;

          std::string version = get_package_version(librados_path);
          if (version != "unknown") {
              clog << "Detected package version: " << version << endl;
          } else {
              clog << "Could not determine package version for librados2, using 'unknown'" << endl;
          }

          dwarfparser.export_to_json(json_output_file, version);
          clog << "Dwarf parsing data exported to " << json_output_file << endl;
          return 0;
      }
  }

  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

  /* Set up libbpf errors and debug info callback */
  libbpf_set_print(libbpf_print_fn);

  /* Load and verify BPF application */
  clog << "Start to load uprobe" << endl;

  /* Open BPF skeleton first (before loading) */
  skel = radostrace_bpf__open();
  if (!skel) {
    cerr << "Failed to open BPF skeleton" << endl;
    return 1;
  }

  /* Set BPF global variables (rodata) - must be done after open but before load.
   * These values match the original macro definitions and typical Ceph builds.
   * Values differ between Ceph versions due to struct layout changes.
   */

  // Struct layout the BPF program needs to walk the OSDOp vector and reach a
  // class-method call's cls/method names.  Taken from the target's own DWARF:
  // OSDOp shrank in Squid when buffer::list did, and a release-keyed table of
  // sizes silently produces garbage the next time a layout moves -- the same
  // reasoning that made osdtrace resolve sizeof(OSDOp) from DWARF.  All three
  // traced libraries are searched because any of them may carry the type.
  const std::string layout_mods[] = {libceph_common_path, librados_path,
                                     librbd_path};
  bool layout_ok = true;

  auto need_size = [&](const char *type) -> __u32 {
    for (const auto& mod : layout_mods) {
      int v = dwarfparser.get_type_size(mod, type);
      if (v > 0) return static_cast<__u32>(v);
    }
    cerr << "No size for " << type << " in the DWARF data" << endl;
    layout_ok = false;
    return 0;
  };

  auto need_off = [&](const char *type,
                      const std::vector<std::string>& path) -> __u32 {
    for (const auto& mod : layout_mods) {
      int v = dwarfparser.get_member_offset(mod, type, path);
      if (v >= 0) return static_cast<__u32>(v);
    }
    cerr << "No offset for " << DwarfParser::member_offset_key(type, path)
         << " in the DWARF data" << endl;
    layout_ok = false;
    return 0;
  };

  skel->rodata->CEPH_OSD_OP_SIZE = need_size("OSDOp");
  // buffer::list begins with buffers_t (_root + _tail = 16 bytes) immediately
  // followed by _carriage; _buffers._root.next is at carriage_off - 16.
  // Keep querying indata._carriage so all embedded DWARF JSONs stay compatible.
  __u32 carriage_off = need_off("OSDOp", {"indata", "_carriage"});
  if (layout_ok && carriage_off < 16) {
    cerr << "Invalid OSDOp::indata._carriage offset: " << carriage_off << endl;
    layout_ok = false;
  } else if (carriage_off >= 16) {
    skel->rodata->CEPH_OSD_OP_BUFFER_HEAD_OFFSET = carriage_off - 16;
  }
  skel->rodata->CEPH_OSD_OP_EXTENT_OFFSET_OFFSET =
      need_off("OSDOp", {"op", "extent", "offset"});
  skel->rodata->CEPH_OSD_OP_EXTENT_LENGTH_OFFSET =
      need_off("OSDOp", {"op", "extent", "length"});
  skel->rodata->CEPH_OSD_OP_CLS_CLASS_OFFSET =
      need_off("OSDOp", {"op", "cls", "class_len"});
  skel->rodata->CEPH_OSD_OP_CLS_METHOD_OFFSET =
      need_off("OSDOp", {"op", "cls", "method_len"});

  // ptr_node and raw live in namespace ceph::buffer, which the DWARF type
  // cache does not index (iterate_types_in_cu skips DW_TAG_namespace), so
  // these two stay fixed.  Unlike the OSDOp layout they have never been
  // version-gated here.
  skel->rodata->CEPH_OSD_OP_BUFFER_RAW_OFFSET = 8;      // offset to _raw in ptr_node
  skel->rodata->CEPH_OSD_OP_BUFFER_OFF_OFFSET = 16;     // offset to _off in ptr_node
  skel->rodata->CEPH_OSD_OP_BUFFER_DATA_OFFSET = 32;    // offset to data in raw

  if (!layout_ok) {
    cerr << "The DWARF data does not describe the OSDOp layout; regenerate it "
            "with -j against a build with debug symbols" << endl;
    radostrace_bpf__destroy(skel);
    return 1;
  }

  clog << "Ceph struct offsets from DWARF:" << endl;
  clog << "  CEPH_OSD_OP_SIZE: " << skel->rodata->CEPH_OSD_OP_SIZE << endl;
  clog << "  CEPH_OSD_OP_EXTENT_OFFSET_OFFSET: " << skel->rodata->CEPH_OSD_OP_EXTENT_OFFSET_OFFSET << endl;
  clog << "  CEPH_OSD_OP_EXTENT_LENGTH_OFFSET: " << skel->rodata->CEPH_OSD_OP_EXTENT_LENGTH_OFFSET << endl;
  clog << "  CEPH_OSD_OP_CLS_CLASS_OFFSET: " << skel->rodata->CEPH_OSD_OP_CLS_CLASS_OFFSET << endl;
  clog << "  CEPH_OSD_OP_CLS_METHOD_OFFSET: " << skel->rodata->CEPH_OSD_OP_CLS_METHOD_OFFSET << endl;
  clog << "  CEPH_OSD_OP_BUFFER_HEAD_OFFSET: " << skel->rodata->CEPH_OSD_OP_BUFFER_HEAD_OFFSET << endl;

  // Collapse each probed varpath to a single load-time offset.  All the
  // op-rooted chains are offset-only; only this->monc->global_id has an
  // intermediate pointer.  Member offsets are struct properties shared by
  // both probes, so they come from the _send_op list; the two probe sites
  // contribute their own root registers.  Take the VarFields from whichever
  // library carries the DWARF info -- in squid the symbol is duplicated
  // across all three with identical layouts, in tentacle only
  // libceph-common has it.
  std::vector<std::string> rados_lib_paths = {
      librados_path, librbd_path, libceph_common_path};
  {
    const std::vector<VarField> *send_vfs = nullptr;
    const std::vector<VarField> *fin_vfs = nullptr;
    for (const auto &p : rados_lib_paths) {
      auto &f2vf = dwarfparser.mod_func2vf[get_basename(p)];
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
      cerr << "DWARF data lacks the Objecter::_send_op/_finish_op variables; "
              "regenerate it with -j against a build with debug symbols" << endl;
      radostrace_bpf__destroy(skel);
      return 1;
    }
    // vf.fields[0] stands for the variable itself; the walk consumes
    // fields[1..].  A chain is collapsible when the root is in a register
    // and no member level needs a dereference.
    auto flat_off = [](const VarField &vf, long long &off) -> bool {
      if (vf.varloc.stack) return false;
      off = 0;
      for (size_t i = 1; i < vf.fields.size(); ++i) {
        if (vf.fields[i].pointer && i >= 2) return false;
        off += vf.fields[i].offset;
      }
      return true;
    };
    long long off[12];
    bool ok = true;
    for (int i = 0; i < 12; ++i) {
      if (i == 1) continue; // global_id handled below
      ok = ok && flat_off((*send_vfs)[i], off[i]);
    }
    // this->monc->global_id: fields[1] = monc member, fields[2] = deref +
    // global_id offset
    const VarField &gid = (*send_vfs)[1];
    ok = ok && !gid.varloc.stack && gid.fields.size() == 3 &&
         gid.fields[2].pointer;
    for (int i = 2; i < 12 && ok; ++i)
      ok = ok && (*send_vfs)[i].varloc.reg == (*send_vfs)[0].varloc.reg;
    // finish side: tid must collapse to the same member offset
    long long fin_tid_off = -1;
    const VarField &fgid = (*fin_vfs)[1];
    ok = ok && flat_off((*fin_vfs)[0], fin_tid_off) && fin_tid_off == off[0];
    ok = ok && !fgid.varloc.stack && fgid.fields.size() == 3 &&
         fgid.fields[2].pointer && fgid.fields[1].offset == gid.fields[1].offset;
    if (!ok) {
      cerr << "Objecter probe variable layout is not offset-collapsible "
              "with this build's DWARF; cannot continue" << endl;
      radostrace_bpf__destroy(skel);
      return 1;
    }
    skel->rodata->SEND_OP_REG = (*send_vfs)[0].varloc.reg;
    skel->rodata->SEND_THIS_REG = gid.varloc.reg;
    skel->rodata->FIN_OP_REG = (*fin_vfs)[0].varloc.reg;
    skel->rodata->FIN_THIS_REG = fgid.varloc.reg;
    skel->rodata->OFF_TID = off[0];
    skel->rodata->OFF_MONC = gid.fields[1].offset;
    skel->rodata->OFF_GLOBAL_ID = gid.fields[2].offset;
    skel->rodata->OFF_TARGET_OSD = off[2];
    skel->rodata->OFF_NAME_LEN = off[3];
    skel->rodata->OFF_NAME_PTR = off[4];
    skel->rodata->OFF_FLAGS = off[5];
    skel->rodata->OFF_POOL = off[6];
    skel->rodata->OFF_SEED = off[7];
    skel->rodata->OFF_ACTING_START = off[8];
    skel->rodata->OFF_ACTING_FINISH = off[9];
    skel->rodata->OFF_OPS_START = off[10];
    skel->rodata->OFF_OPS_SIZE = off[11];
    clog << "Collapsed varpaths: send op reg " << skel->rodata->SEND_OP_REG
         << ", finish op reg " << skel->rodata->FIN_OP_REG
         << ", tid+" << off[0] << " osd+" << off[2] << endl;
  }

  /* Now load the BPF program with the configured globals */
  ret = radostrace_bpf__load(skel);
  if (ret) {
    cerr << "Failed to load BPF skeleton: " << ret << endl;
    radostrace_bpf__destroy(skel);
    return 1;
  }

  clog << "BPF prog loaded" << endl;

  // Attach uprobes for every (lib, func) where the lib actually contains
  // the symbol.  attach_uprobe already prints "func_addr is zero ...
  // skipping" and returns -1 for the absent ones.  Without iterating all
  // three libs, tentacle (Objecter only in libceph-common) would attach
  // nothing and silently produce zero trace rows.
  for (const auto& p : rados_lib_paths) {
    attach_uprobe(skel->progs.uprobe_send_op, dwarfparser, p, "Objecter::_send_op", process_id);
    attach_uprobe(skel->progs.uprobe_finish_op, dwarfparser, p, "Objecter::_finish_op", process_id);
  }

  clog << "New a ring buffer" << endl;

  rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
  if (!rb) {
    cerr << "failed to setup ring_buffer" << endl;
    ret = -1;
    goto cleanup;
  }

  /* Set up timeout if provided - start counting after initialization is complete */
  if (timeout > 0) {
      signal(SIGALRM, timeout_handler);
      alarm(timeout);
      if (csv_stdout)
        std::cerr << "Execution timeout set to " << timeout << " seconds.\n";
      else
        std::cout << "Execution timeout set to " << timeout << " seconds.\n";
  } else {
      if (csv_stdout)
        std::cerr << "No execution timeout set (unlimited).\n";
      else
        std::cout << "No execution timeout set (unlimited).\n";
  }

  if (export_csv && csv_stdout) {
    csv_fp = stdout;
    setvbuf(stdout, NULL, _IOLBF, 0);
    print_radostrace_csv_header(csv_fp);
  }

  // Install stop handlers only once polling starts so SIGINT/SIGTERM abort
  // immediately during slow DWARF startup.
  signal(SIGINT, signal_handler);
  signal(SIGTERM, signal_handler);

  clog << "Started to poll from ring buffer" << endl;

  // BPF programs submit events with BPF_RB_NO_WAKEUP, so the kernel never
  // sends a wakeup (irq_work / IPI) from inside the uprobe.  Instead we drain
  // the ring buffer ourselves, sleeping only when a drain found it empty so
  // that a burst larger than the ring can be consumed without dropping
  // events.  Output latency is bounded by RINGBUF_DRAIN_INTERVAL_MS.
  ret = 0;
  while (!got_sigint && (!timeout_occurred || timeout == -1)) {
    ret = ring_buffer__consume(rb);
    if (ret < 0)
      break;
    if (ret == 0)
      usleep(RINGBUF_DRAIN_INTERVAL_MS * 1000);
  }

  if (ret < 0) {
    cerr << "Error draining ring buffer: " << -ret << endl;
    goto cleanup;
  }

  // On timeout, SIGINT, or SIGTERM the ops still in the map are printed as rows with
  // Complete=0; nothing else is written to stdout so the event stream stays
  // clean for consumers.
  if (timeout_occurred || got_sigint) {
    // Detach first so no new finish events race with the map walk, then
    // drain what the probes already submitted (consume, not poll: with
    // BPF_RB_NO_WAKEUP the epoll fd never signals readiness).
    radostrace_bpf::detach(skel);
    ret = ring_buffer__consume(rb);
    if (ret < 0) {
      cerr << "Error draining ring buffer: " << -ret << endl;
      goto cleanup;
    }
    report_hung_ops(skel);
  }

cleanup:
  fflush(stdout);  // rows before the stderr log line when both are redirected
  clog << "Clean up the eBPF program" << endl;
  ring_buffer__free(rb);
  radostrace_bpf__destroy(skel);
  return ret < 0 ? 1 : 0;
}

