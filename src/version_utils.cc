#include "version_utils.h"
#include <iostream>
#include <fstream>
#include <dirent.h>
#include <ctype.h>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <vector>
#include <dlfcn.h>
#include <link.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <elf.h>
#include <gelf.h>
#include "nlohmann/json.hpp"

using json = nlohmann::json;

// Build-time metadata. The Makefile injects these via -D flags when
// compiling this translation unit. The fallbacks here let the file still
// compile if it is built outside the project Makefile (e.g. for IDE
// indexing), in which case the --version output simply reports "unknown".
#ifndef CEPHTRACE_VERSION
#define CEPHTRACE_VERSION "unknown"
#endif
#ifndef CEPHTRACE_BUILD_DATE
#define CEPHTRACE_BUILD_DATE "unknown"
#endif
#ifndef CEPHTRACE_GIT_DESCRIBE
#define CEPHTRACE_GIT_DESCRIBE ""
#endif
#ifndef CEPHTRACE_GIT_BRANCH
#define CEPHTRACE_GIT_BRANCH ""
#endif

std::string get_package_version(const std::string& library_path) {
    // Extract the library name from the path
    std::string lib_name;
    size_t last_slash = library_path.find_last_of('/');
    if (last_slash != std::string::npos) {
        lib_name = library_path.substr(last_slash + 1);
    } else {
        lib_name = library_path;
    }

    // Remove .so extension and version numbers
    std::string base_name = lib_name;
    size_t dot_pos = base_name.find(".so");
    if (dot_pos != std::string::npos) {
        base_name = base_name.substr(0, dot_pos);
    }

    // Remove "lib" prefix if present
    if (base_name.substr(0, 3) == "lib") {
        base_name = base_name.substr(3);
    }

    // Determine alternative package names for Ceph libraries
    std::vector<std::string> alt_names;
    if (base_name == "rados") {
        alt_names = {"librados2", "ceph-common"};
    } else if (base_name == "rbd") {
        alt_names = {"librbd1", "ceph-common"};
    } else if (base_name == "ceph-common") {
        alt_names = {"ceph-common"};
    } else if (base_name == "ceph-osd") {
        alt_names = {"ceph-osd", "ceph-common"};
    } else if (base_name == "radosgw") {
        alt_names = {"radosgw", "ceph-radosgw", "ceph-common"};
    } else {
        alt_names = {base_name};
    }

    char buffer[256];
    std::string result = "";

    // Detect which package manager is available
    bool has_dpkg = (access("/usr/bin/dpkg", X_OK) == 0);
    bool has_rpm = (access("/usr/bin/rpm", X_OK) == 0);

    // Try dpkg first (Debian/Ubuntu)
    if (has_dpkg) {
        for (const auto& pkg_name : alt_names) {
            std::string cmd = "dpkg -s " + pkg_name + " 2>/dev/null | grep '^Version:' | cut -d' ' -f2";
            FILE* pipe = popen(cmd.c_str(), "r");
            if (pipe) {
                result = "";
                while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
                    result += buffer;
                }
                pclose(pipe);

                if (!result.empty() && result[result.length()-1] == '\n') {
                    result.erase(result.length()-1);
                }

                if (!result.empty()) {
                    return result;
                }
            }
        }
    }

    // Try rpm (CentOS/RHEL/Rocky)
    if (has_rpm && result.empty()) {
        for (const auto& pkg_name : alt_names) {
            std::string cmd = "rpm -q " + pkg_name + " --queryformat '%{EPOCH}:%{VERSION}-%{RELEASE}' 2>/dev/null";
            FILE* pipe = popen(cmd.c_str(), "r");
            if (pipe) {
                result = "";
                while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
                    result += buffer;
                }
                pclose(pipe);

                if (!result.empty() && result[result.length()-1] == '\n') {
                    result.erase(result.length()-1);
                }

                // Check if the package is not installed (rpm returns "package X is not installed")
                if (!result.empty() && result.find("not installed") == std::string::npos) {
                    return result;
                }
                result = "";
            }
        }
    }

    return result.empty() ? "unknown" : result;
}

bool check_process_library_deleted(int pid, const std::string& lib_name) {
    std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream maps_file(maps_path);
    if (!maps_file.is_open()) {
        std::cerr << "Error: Could not open " << maps_path << " for process " << pid << std::endl;
        return true;
    }
    
    std::string line;
    bool is_deleted = false;
    
    // Look for the library in the process memory maps
    while (std::getline(maps_file, line)) {
        // Parse the maps line to extract the library path
        // Format: start-end perms offset dev inode path
        if (line.find(lib_name) != std::string::npos) {
            // Check if the library is marked as deleted (old version still in memory)
            if (line.find("(deleted)") != std::string::npos) {
                is_deleted = true;
                std::cerr << lib_name << " is deleted in process " << pid << std::endl;
                break;
            }
        }
    }
    
    maps_file.close();
    return is_deleted;
}

// Check if the library is updated on disk and old version is still in use
bool check_library_deleted(int process_id, const std::string& lib_name) {
    
    if (process_id > 0) {
        // Check specific process
        bool found_deleted = check_process_library_deleted(process_id, lib_name);
        if (found_deleted) {
            return true;
        }
    } else {
        // Check all processes using lib_name
        std::vector<int> pids;
        
        // Find all processes that have lib_name loaded
        DIR* proc_dir = opendir("/proc");
        if (!proc_dir) {
            std::cerr << "Error: Could not open /proc directory" << std::endl;
            return true;
        }
        
        struct dirent* entry;
        while ((entry = readdir(proc_dir)) != NULL) {
            // Check if it's a numeric directory (process ID)
            if (entry->d_type == DT_DIR && isdigit(entry->d_name[0])) {
                int pid = std::stoi(entry->d_name);
                std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
                std::ifstream maps_file(maps_path);
                
                if (maps_file.is_open()) {
                    std::string line;
                    bool has_lib = false;
                    
                    while (std::getline(maps_file, line)) {
                        if (line.find(lib_name) != std::string::npos) {
                            has_lib = true;
                            break;
                        }
                    }
                    
                    if (has_lib) {
                        pids.push_back(pid);
                    }
                    
                    maps_file.close();
                }
            }
        }
        closedir(proc_dir);
        
        // Check if any process is using deleted library 
        for (int pid : pids) {
            bool found_deleted = check_process_library_deleted(pid, lib_name);
            if (found_deleted) {
                return true;
            }
        }
    }

    return false;
}

// Find library path by parsing /proc/<pid>/maps.
// This is more reliable than dlopen or a static directory search when
// targeting a specific process: the maps name the exact file the process
// loaded, covering containerized and snap-confined layouts (e.g. LXD's qemu
// mapping librbd from /snap/lxd/<rev>/lib/...).  The returned path is
// relative to the target's mount namespace; callers prefix /proc/<pid>/root.
static std::string find_library_path_from_maps(const std::string& lib_name, int pid) {
    std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream maps_file(maps_path);
    if (!maps_file.is_open()) {
        std::cerr << "Warning: Could not open " << maps_path << std::endl;
        return "";
    }

    std::string line;
    while (std::getline(maps_file, line)) {
        // /proc/pid/maps format: address perms offset dev inode pathname
        size_t slash = line.find('/');
        if (slash == std::string::npos ||
            line.find("(deleted)", slash) != std::string::npos)
            continue;
        std::string path = line.substr(slash);
        std::string base = path.substr(path.find_last_of('/') + 1);
        // Match the soname as a prefix so versioned filenames resolve too
        // (librbd.so.1 -> librbd.so.1.17.0).
        if (base.compare(0, lib_name.size(), lib_name) == 0) {
            // Prefer the soname symlink next to the real file when it exists
            // (librbd.so.1.19.0 -> librbd.so.1): the DWARF function tables
            // are keyed by soname basename (mod_func2pc/mod_func2vf), so a
            // versioned basename would make every lookup miss and silently
            // skip the uprobes on that library.
            if (base != lib_name) {
                std::string soname_path =
                    path.substr(0, path.find_last_of('/') + 1) + lib_name;
                std::string host_view =
                    "/proc/" + std::to_string(pid) + "/root" + soname_path;
                if (access(host_view.c_str(), F_OK) == 0)
                    path = soname_path;
            }
            std::clog << "Found library " << lib_name << " from maps at: "
                      << path << std::endl;
            return path;
        }
    }
    return "";
}

// Search the common library directories under root_prefix (empty for the
// host, "/proc/<pid>/root" for a target process's mount namespace).  The
// returned path excludes the prefix, i.e. it is namespace-relative.
static std::string search_library_dirs(const std::string& lib_name,
                                       const std::string& root_prefix) {
    std::vector<std::string> search_dirs = {
        "./lib",
        "/lib",
        "/lib64",
        "/lib64/ceph",
        "/usr/lib",
        "/usr/lib/ceph",
        "/usr/lib64",
        "/usr/lib64/ceph",
#if defined(__aarch64__)
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu/ceph",
        "/snap/microceph/current/lib/aarch64-linux-gnu",
        "/snap/microceph/current/lib/aarch64-linux-gnu/ceph",
#elif defined(__x86_64__)
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu/ceph",
        "/snap/microceph/current/lib/x86_64-linux-gnu",
        "/snap/microceph/current/lib/x86_64-linux-gnu/ceph",
#endif
        "/usr/local/lib",
        "/usr/local/lib/ceph"
    };

    // Try different possible filenames for the library
    std::vector<std::string> possible_names;
    if (lib_name.find(".so") == std::string::npos) {
        // If no .so extension, try common patterns
        possible_names.push_back("lib" + lib_name + ".so");
        possible_names.push_back("lib" + lib_name + ".so.1");
        possible_names.push_back("lib" + lib_name + ".so.2");
    } else {
        possible_names.push_back(lib_name);
    }

    for (const auto& dir : search_dirs) {
        for (const auto& name : possible_names) {
            std::string full_path = dir + "/" + name;
            if (access((root_prefix + full_path).c_str(), F_OK) == 0) {
                std::clog << "Found library " << lib_name << " at: " << full_path << std::endl;
                return full_path;
            }
        }
    }

    return "";
}

std::string find_library_path(const std::string& lib_name, int pid) {
    // If a PID is specified, prefer the process's maps: they name the exact
    // file it loaded.  Fall back to searching the common directories inside
    // its mount namespace (via /proc/<pid>/root) for a library that is on
    // the target's filesystem but not mapped — e.g. librbd.so.1 when the
    // target is a radosgw; uprobes attach to the file, so that still works.
    if (pid != -1) {
        std::string result = find_library_path_from_maps(lib_name, pid);
        if (!result.empty())
            return result;
        std::clog << "Could not find " << lib_name << " in /proc/" << pid
                  << "/maps, searching its filesystem" << std::endl;
        return search_library_dirs(
            lib_name, "/proc/" + std::to_string(pid) + "/root");
    }

    // No PID: find the library on the host.  First try dlopen.
    void* handle = dlopen(lib_name.c_str(), RTLD_LAZY | RTLD_NOLOAD);
    if (!handle) {
        // If not loaded, try to load it
        handle = dlopen(lib_name.c_str(), RTLD_LAZY);
    }

    if (handle) {
        // Get the path using dlinfo
        struct link_map* link_map;
        if (dlinfo(handle, RTLD_DI_LINKMAP, &link_map) == 0 && link_map) {
            std::string path = link_map->l_name;
            dlclose(handle);
            if (!path.empty() && path != lib_name) {
                std::clog << "Found library " << lib_name << " at: " << path << std::endl;
                return path;
            }
        } else {
            dlclose(handle);
        }
    }

    // Fallback: search in common library directories
    return search_library_dirs(lib_name, "");
}

std::string find_executable_path(const std::string& exe_name) {
    // First check if exe_name is already an absolute path
    if (exe_name[0] == '/' && access(exe_name.c_str(), X_OK) == 0) {
        return exe_name;
    }

    // Always try /usr/bin first
    std::string usr_bin_path = "/usr/bin/" + exe_name;
    if (access(usr_bin_path.c_str(), X_OK) == 0) {
        std::clog << "Found executable " << exe_name << " at: " << usr_bin_path << std::endl;
        return usr_bin_path;
    }

    // Get PATH environment variable
    const char* path_env = getenv("PATH");
    if (path_env) {
        std::string path_str(path_env);
        std::vector<std::string> paths;

        // Split PATH by ':'
        size_t start = 0;
        size_t end = path_str.find(':');
        while (end != std::string::npos) {
            paths.push_back(path_str.substr(start, end - start));
            start = end + 1;
            end = path_str.find(':', start);
        }
        paths.push_back(path_str.substr(start));

        // Search in PATH directories
        for (const auto& dir : paths) {
            if (!dir.empty()) {
                std::string full_path = dir + "/" + exe_name;
                if (access(full_path.c_str(), X_OK) == 0) {
                    std::clog << "Found executable " << exe_name << " at: " << full_path << std::endl;
                    return full_path;
                }
            }
        }
    }

    // Fallback: search in other common system directories
    std::vector<std::string> common_dirs = {
        "/usr/local/bin",
        "/bin",
        "/sbin",
        "/usr/sbin",
        "/usr/local/sbin",
        "./bin/" // for local vstart cluster
    };

    for (const auto& dir : common_dirs) {
        std::string full_path = dir + "/" + exe_name;
        if (access(full_path.c_str(), X_OK) == 0) {
            std::clog << "Found executable " << exe_name << " at: " << full_path << std::endl;
            return full_path;
        }
    }

    return "";
}
bool check_process_executable_deleted(int pid, const std::string& exe_name) {
    // Check /proc/PID/exe symlink
    std::string exe_path = "/proc/" + std::to_string(pid) + "/exe";
    char exe_target[PATH_MAX];
    ssize_t len = readlink(exe_path.c_str(), exe_target, sizeof(exe_target) - 1);

    if (len == -1) {
        // Could not read the symlink (process might not exist or no permission)
        return false;
    }

    exe_target[len] = '\0';
    std::string target_str(exe_target);

    // Check if the executable path contains "(deleted)"
    if (target_str.find("(deleted)") != std::string::npos) {
        // Also check if this is the executable we're looking for
        if (target_str.find(exe_name) != std::string::npos) {
            std::cerr << exe_name << " is deleted in process " << pid << std::endl;
            return true;
        }
    }

    return false;
}

bool parse_ceph_version(const std::string& version, int& major, int& minor,
                        int& patch) {
    if (version.empty() || version == "unknown") {
        return false;
    }

    // Parse version string to extract major.minor.patch
    // Formats:
    // - dpkg: "19.2.0-0ubuntu0.22.04.1" or "17.2.9-0ubuntu0.22.04.1"
    // - rpm:  "2:19.2.0-1.el9" (epoch:version-release)
    std::string ver_str = version;

    // Remove epoch prefix if present (rpm format: "epoch:version")
    size_t colon_pos = ver_str.find(':');
    if (colon_pos != std::string::npos) {
        ver_str = ver_str.substr(colon_pos + 1);
    }

    // Extract major.minor.patch by parsing until non-version characters
    major = minor = patch = 0;
    if (sscanf(ver_str.c_str(), "%d.%d.%d", &major, &minor, &patch) < 2) {
        return false;
    }
    return true;
}

bool is_ceph_version_squid_or_above(const std::string& version) {
    int major = 0, minor = 0, patch = 0;
    if (!parse_ceph_version(version, major, minor, patch)) {
        return false;
    }

    // squid is 19.2.0, so check if version >= 19.2.0
    // Compare as: major * 10000 + minor * 100 + patch
    int current = major * 10000 + minor * 100 + patch;
    int squid = 19 * 10000 + 2 * 100 + 0;  // 19.2.0

    return current >= squid;
}

bool check_executable_deleted(int process_id, const std::string& exe_name) {
    if (process_id > 0) {
        // Check specific process
        return check_process_executable_deleted(process_id, exe_name);
    } else {
        // Check all processes
        DIR* proc_dir = opendir("/proc");
        if (!proc_dir) {
            std::cerr << "Error: Could not open /proc directory" << std::endl;
            return false;
        }

        struct dirent* entry;
        while ((entry = readdir(proc_dir)) != NULL) {
            // Check if it's a numeric directory (process ID)
            if (entry->d_type == DT_DIR && isdigit(entry->d_name[0])) {
                int pid = std::stoi(entry->d_name);

                // First check if this process is running the executable we're interested in
                std::string exe_path = "/proc/" + std::to_string(pid) + "/exe";
                char exe_target[PATH_MAX];
                ssize_t len = readlink(exe_path.c_str(), exe_target, sizeof(exe_target) - 1);

                if (len != -1) {
                    exe_target[len] = '\0';
                    std::string target_str(exe_target);

                    // Check if this process is running our target executable
                    if (target_str.find(exe_name) != std::string::npos) {
                        // Check if the executable is marked as deleted
                        if (target_str.find("(deleted)") != std::string::npos) {
                            std::cerr << exe_name << " is deleted in process " << pid << std::endl;
                            closedir(proc_dir);
                            return true;
                        }
                    }
                }
            }
        }
        closedir(proc_dir);
    }

    return false;
}

std::string get_elf_build_id(const std::string& path) {
    if (elf_version(EV_CURRENT) == EV_NONE) {
        return "";
    }

    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return "";
    }

    Elf* elf = elf_begin(fd, ELF_C_READ, nullptr);
    if (!elf) {
        close(fd);
        return "";
    }

    std::string result;
    size_t shstrndx = 0;

    if (elf_getshdrstrndx(elf, &shstrndx) != 0) {
        elf_end(elf);
        close(fd);
        return "";
    }

    // Walk SHT_NOTE sections, look for ".note.gnu.build-id".  This is
    // typically the only build-id note in cephtrace's target binaries; if
    // the binary was unusually stripped to PT_NOTE-only the lookup will
    // miss and the caller falls back to live DWARF parsing — that's fine.
    for (Elf_Scn* scn = elf_nextscn(elf, nullptr); scn != nullptr;
         scn = elf_nextscn(elf, scn)) {
        GElf_Shdr shdr;
        if (gelf_getshdr(scn, &shdr) != &shdr) continue;
        if (shdr.sh_type != SHT_NOTE) continue;

        const char* name = elf_strptr(elf, shstrndx, shdr.sh_name);
        if (!name || strcmp(name, ".note.gnu.build-id") != 0) continue;

        Elf_Data* data = elf_getdata(scn, nullptr);
        if (!data || !data->d_buf) continue;

        size_t off = 0, name_off = 0, desc_off = 0;
        GElf_Nhdr nhdr;
        while ((off = gelf_getnote(data, off, &nhdr, &name_off, &desc_off)) > 0) {
            if (nhdr.n_type != NT_GNU_BUILD_ID) continue;
            const unsigned char* desc =
                static_cast<const unsigned char*>(data->d_buf) + desc_off;
            char hex[3];
            result.reserve(nhdr.n_descsz * 2);
            for (size_t i = 0; i < nhdr.n_descsz; ++i) {
                std::snprintf(hex, sizeof(hex), "%02x", desc[i]);
                result += hex;
            }
            break;
        }
        if (!result.empty()) break;
    }

    elf_end(elf);
    close(fd);
    return result;
}

std::string get_host_arch() {
    struct utsname u;
    if (uname(&u) != 0) return "";
    std::string m = u.machine;
    // Match dpkg --print-architecture's naming so values round-trip with
    // package metadata and with the existing per-distro file layout.
    if (m == "x86_64") return "amd64";
    if (m == "aarch64") return "arm64";
    if (m == "ppc64le") return "ppc64el";
    if (m == "s390x") return "s390x";
    if (m == "armv7l" || m == "armv6l") return "armhf";
    if (m == "i686" || m == "i386") return "i386";
    return m;
}

void print_tool_version(const char* tool_name) {
    const std::string version = CEPHTRACE_VERSION;
    const std::string git_describe = CEPHTRACE_GIT_DESCRIBE;
    const std::string git_branch = CEPHTRACE_GIT_BRANCH;
    const std::string build_date = CEPHTRACE_BUILD_DATE;

    // A development build is anything built from a git checkout — the
    // Makefile only populates GIT_DESCRIBE when `git` succeeds. Release
    // tarballs / .deb builds ship without .git and so produce an empty
    // string, which we treat as the release-build path.
    const bool is_dev_build = !git_describe.empty();

    std::cout << tool_name << " " << version;
    if (is_dev_build) {
        std::cout << " (development build)";
    }
    std::cout << "\n";

    if (is_dev_build) {
        std::cout << "Based on:  cephtrace " << version << "\n";
        std::cout << "Git:       " << git_describe;
        if (!git_branch.empty() && git_branch != "HEAD") {
            std::cout << " (branch " << git_branch << ")";
        }
        std::cout << "\n";
    }
    std::cout << "Built:     " << build_date << std::endl;
}

std::string get_version_from_json(const std::string& json_file) {
    try {
        std::ifstream input(json_file);
        if (!input.is_open()) {
            return "";
        }

        json j;
        input >> j;
        input.close();

        if (j.contains("version")) {
            return j["version"].get<std::string>();
        }
    } catch (const std::exception& e) {
        std::cerr << "Error reading version from JSON: " << e.what() << std::endl;
    }

    return "";
}
