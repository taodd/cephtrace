# rgwtrace

**rgwtrace** is an eBPF-based tool for tracing Ceph RADOS Gateway (`radosgw`) S3 and Swift requests in real-time. It breaks down every request into per-stage latencies without restarting services, modifying configurations, or installing debug symbols for covered Ceph versions.

## Overview

rgwtrace attaches **entry-only uprobes** (no uretprobes) to `radosgw` request lifecycle functions. Because Beast processes requests on Boost.Context coroutines that can migrate or suspend across stack frames, entry-only probes avoid return-probe stack corruption and correlate every stage in-kernel using the `(pid, req_id)` key stored in a BPF LRU hash map.

Instrumented entry points:
- `req_state::req_state` (request creation)
- `Strategy::apply` (authentication)
- `rgw_process_authenticated` (authorization / op dispatch)
- `rate_limit` (op execution start)
- `RadosWriter::drain` (object write commit boundary)
- `end_header` (HTTP response headers sent)
- `rgw_log_op` (request logging / response body completion)
- `req_state::~req_state` (request completion and event emission)

## Lifecycle Stages

All stage latencies are reported in microseconds (μs) and sum to `total`:

| Stage | Metadata Ops (`CreateBucket`, `ListBucket`, `StatObj`, etc.) | Data PUT (`PutObj` / `PostObj`) | Data GET (`GetObj`, HTTP < 300) |
|-------|--------------------------------------------------------------|---------------------------------|---------------------------------|
| **sched** | Request creation to auth start (or perm start if auth skipped) | Request creation to auth start | Request creation to auth start |
| **auth** | `Strategy::apply` to `rgw_process_authenticated` | `Strategy::apply` to `rgw_process_authenticated` | `Strategy::apply` to `rgw_process_authenticated` |
| **perm** | `rgw_process_authenticated` to `rate_limit` | `rgw_process_authenticated` to `rate_limit` | `rgw_process_authenticated` to `rate_limit` |
| **data** | `0` | Body upload / write drain (`rate_limit` to `RadosWriter::drain`, or to `end_header` if aborted) | Response body transfer (`end_header` to `rgw_log_op`) |
| **exec** | Op execution (`rate_limit` to `end_header`) | Commit / finalize (`RadosWriter::drain` to `end_header`, `0` if aborted) | First-byte lookup / exec (`rate_limit` to `end_header`) |
| **resp** | Response completion (`end_header` / `rgw_log_op` to `req_state::~req_state`) | Response completion to `req_state::~req_state` | Response completion to `req_state::~req_state` |
| **total** | `req_state::req_state` to `req_state::~req_state` | `req_state::req_state` to `req_state::~req_state` | `req_state::req_state` to `req_state::~req_state` |

Notes:
- Early auth failures (e.g. HTTP 403) report `perm = 0`, `exec = 0`, `data = 0`, with `auth` ending at `end_header`.
- Failed GET requests (HTTP >= 300, e.g. 404) report `data = 0` and `exec` up to `end_header`.
- Unauthenticated operations that bypass `Strategy::apply` report `auth = 0` and fold wait time into `sched`.

## Quick Start

```bash
# List active radosgw processes (native and containerized)
sudo ./rgwtrace --list

# Trace a specific radosgw process
sudo ./rgwtrace -p <radosgw-pid>

# Trace all traceable radosgw processes on the host
sudo ./rgwtrace -a

# Capture only slow requests (>= 50 ms) for 60 seconds and save CSV
sudo ./rgwtrace -a -l 50 -t 60 -o slow_rgw.csv

# Trace internal RGW background activities only (gc, lc, reshard, objexp, quota, usage, notify)
sudo ./rgwtrace -p <radosgw-pid> -b

# Trace both client requests and internal background activities
sudo ./rgwtrace -p <radosgw-pid> -B
```

## Background Activities (`-b` / `-B`)

| Activity | Probe(s) | Reported `items` | Reported `target` |
|----------|----------|------------------|-------------------|
| `gc` | `RGWGC::process(int index, ...)`, `cls_refcount_put` | Refcount removals scheduled | `gc.<shard_id>` |
| `lc` | `cls_rgw_lc_set_entry`, `cls_rgw_lc_rm_entry` (entry-only) | `1` | Bucket name (`<tenant>/<bucket>` when tenanted) |
| `reshard` | `RGWReshard::process_entry` | New shard count | `<bucket> (<old>-><new> shards)` |
| `objexp` | `RGWObjectExpirer::garbage_single_object` | `1` | `<bucket>/<object>` |
| `quota` | `RGWOwnerStatsCache::sync_bucket` | `1` | Bucket name |
| `usage` | `RGWRados::cls_obj_usage_log_add` | `1` | Usage log shard OID |
| `notify` | `RGWPubSubEndpoint::create`, `cls_2pc_queue_remove_entries` (entry-only, `notif-worker`) | Entries queued for removal (push batch measured up to queueing removal, not OSD removal completion) | `<topic> -> <endpoint>` |

Idle empty GC shard polls are suppressed so only non-empty or failing GC runs are emitted. In `-b` mode, console output prints `pid, tid, activity, items, ret, lat_us, target` (and matching CSV columns with `-o`). In `-B` mode, background events are prefixed with `[bg]` on stdout and written as `method=BG` rows in the 15-column CSV schema.

## Command-Line Options

| Option | Description |
|--------|-------------|
| `-p, --pid <pid>` | Attach uprobes only to the specified `radosgw` process ID (mandatory for containerized tracing by PID) |
| `-a, --all` | Trace all traceable `radosgw` processes on the host (native and containerized) |
| `-b, --background` | Trace internal RGW background activities only (`gc`, `lc`, `reshard`, `objexp`, `quota`, `usage`, `notify`) |
| `-B, --with-background` | Trace both foreground client requests and internal background activities |
| `-l, --latency <ms>` | Only emit requests with total latency >= threshold in milliseconds (filtered in-kernel) |
| `-t, --timeout <seconds>` | Run for the specified duration in seconds and exit |
| `-o, --output [file]` | Also export captured events to CSV (default: `rgwtrace_events.csv`) |
| `-j, --export-json <file>` | Export parsed DWARF offsets to a JSON file and exit |
| `-i, --import-json <file>` | Import DWARF offsets from a JSON file |
| `--skip-version-check` | Skip Ceph version check when importing DWARF JSON (useful when host and container versions differ) |
| `--list` | List active `radosgw` processes (PID, container status, traceability, Ceph version) and exit |
| `--list-embedded` | List Ceph versions with DWARF data compiled into this binary and exit |
| `-V, --version` | Print version information and exit |
| `-h, --help` | Show help message and exit |

## Sample Output

```
     pid       req  method  op                  status        size     sched      auth      perm      data      exec      resp     total  target
   24812  10485761  PUT     PutObj                 200     1048576        42       318       195      8420      1640       112     10727  mybucket/data/part-0001
   24812  10485762  GET     GetObj                 200     1048576        38       294       181      3150      1420        98      5181  mybucket/data/part-0001
   24812  10485763  HEAD    StatObj                200           0        31       276       164         0       812        74      1357  mybucket/data/part-0001
   24812  10485764  GET     GetObj                 404           0        35       289       170         0       645        69      1208  mybucket/missing-key
```

When `-o` is enabled, events are written with the CSV header:

```
pid,req,method,op,status,size,sched_us,auth_us,perm_us,data_us,exec_us,resp_us,total_us,bucket,target
```

## DWARF Symbol Handling

rgwtrace resolves probe addresses and struct field offsets using one of three sources:

1. **Embedded DWARF data** — Pre-parsed offsets for covered Ceph releases are compiled directly into the binary and matched by the `radosgw` ELF build-id (including processes inside containers or snaps). Check coverage with `rgwtrace --list-embedded`.
2. **DWARF JSON file (`-i` / `-j`)** — Export offsets once on a machine with `radosgw-dbgsym` (or equivalent debuginfo) installed using `sudo ./rgwtrace -j rgwtrace_dwarf.json`, then reuse that file on production nodes with `-i rgwtrace_dwarf.json`. Pass `--skip-version-check` if the host package version differs from the target container.
3. **Live DWARF parsing** — When debug symbols are installed locally and no embedded or JSON match is used, rgwtrace parses the `radosgw` binary's DWARF sections directly at startup.

## Man Page

For the command-line reference:
```bash
man rgwtrace
```
Or see: [rgwtrace.8](man/8/rgwtrace.rst)

## See Also
- [osdtrace](osdtrace.md) - OSD-side latency breakdown
- [radostrace](radostrace.md) - Client-side librados operation tracing
- [kfstrace](kfstrace.md) - Kernel client (CephFS/RBD) tracing
