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

Background activity lines are headerless and self-describing (`HH:MM:SS.mmm [bg:<activity>] key=value ...`) so each subsystem reports the metrics that matter most for it rather than fitting into a fixed column schema.

| Activity | Probe(s) | Key Metrics Reported |
|----------|----------|----------------------|
| `reshard` | `RGWRados::check_bucket_shards`, `RGWRados::add_bucket_to_reshard`, `RGWReshard::process_entry`, `RGWBucketReshard::do_reshard`, `RGWBucketReshard::reshard_process`, `cls_rgw_bi_list`, `RGWRados::block_while_resharding`, `end_header` | Queue triggers (`shards=cur->planned`, `est_objs`, `est_keys_per_shard`), active reshard start/phase transitions (`logrecord(non-blocking)` -> `blocking` -> `commit`), live per-second progress (`state=progressing` vs `state=STALLED(no_progress=Xs)`, `shards_done=k/N`, `copied`, `rate`), per-shard key counts (`keys_per_shard=min/avg/max`), client ops blocked (`op`, `shard`, `obj`, `blocked_now`, `wait_ms`, `retries`), and completion breakdown (`total_ms`, `logrecord_ms`, `blocking_ms`, `commit_ms`, `total_keys`, `blocked_ops`, `max_wait_ms`). Supports attaching mid-reshard. |
| `gc` | `RGWGC::process(int index, ...)`, `cls_refcount_put` | `shard=gc.<id>`, `refcount_puts`, `ret`, `lat_us` (idle empty GC shard polls are suppressed) |
| `lc` | `cls_rgw_lc_set_entry`, `cls_rgw_lc_rm_entry` (entry-only) | `bucket` (`<tenant>/<bucket>` when tenanted), `ret`, `lat_us` |
| `objexp` | `RGWObjectExpirer::garbage_single_object` | `target=<bucket>/<object>`, `ret`, `lat_us` |
| `quota` | `RGWOwnerStatsCache::sync_bucket` | `bucket`, `ret`, `lat_us` |
| `usage` | `RGWRados::cls_obj_usage_log_add` | `shard=<usage_log_oid>`, `ret`, `lat_us` |
| `notify` | `RGWPubSubEndpoint::create`, `cls_2pc_queue_remove_entries` (entry-only, `notif-worker`) | `entries` (push batch measured up to queueing removal, not OSD removal completion), `ret`, `lat_us`, `target=<topic> -> <endpoint>` |

When `-o` is enabled, `-b` mode writes CSV rows with columns `pid,tid,activity,event,ret,lat_us,detail`; `-B` mode writes background events as `method=BG` rows in the 15-column CSV schema.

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

Foreground requests are printed in a headerless, self-describing `osdtrace`-style format. Each RGW op line includes any stalls detected during its lifecycle (`stalls [...]`, such as bucket reshard blocking, slow `.dir.*` bucket-index ops as `bucket_index_slow`, slow or resent RADOS ops, rate limiting, auth/scheduler stalls, or slow client I/O) and is followed by indented `rados` lines listing every librados OSD op issued by that request (reusing `radostrace`'s `Objecter::_send_op`/`_finish_op` tracing and embedded DWARF data). In-flight requests or async RADOS ops stuck for 5+ seconds emit periodic live `rgw_stuck` / `rados_async_stuck` alerts, slow late async completions (e.g. Phase-3 `bucket_complete_op`) emit `rados_async` lines, and when slow `.dir.*` index ops occur an exit `hot_index` summary highlights hot or unsharded bucket-index shards:

```
15:42:10.123 rgw pid 24812 req 10485761 PUT PutObj status 200 size 4096 target mybucket/part-0001 sched 42 auth 218 perm 135 data 1820 exec 640 resp 85 total 2940 rados_ops 3 rados_us 2140
  rados sent 15:42:10.120 tid 4812 pg 6.1a osd 1 acting [1,0,2] W size 4096 lat 1120 object 2a1b3c.4184.1_part-0001 ops [create writefull setxattr ...+1][0, 4096]
  rados sent 15:42:10.121 tid 4813 pg 5.3f osd 2 acting [2,1,0] W size 0 lat 480 object .dir.2a1b3c.4184.1.0 ops [call(rgw.bucket_prepare_op)]
  rados sent 15:42:10.122 tid 4814 pg 5.3f osd 2 acting [2,1,0] W size 0 lat 540 object .dir.2a1b3c.4184.1.0 ops [call(rgw.bucket_complete_op)]
15:42:15.489 rgw pid 24812 req 10485762 PUT PutObj status 200 size 4096 target bigbucket/obj-99 sched 38 auth 195 perm 120 data 5018200 exec 890 resp 95 total 5019538 stalls [reshard_block:5014ms@15:42:10.474(shard=12,waits=1)] rados_ops 6 rados_us 4120
  rados sent 15:42:10.472 tid 4901 pg 6.2b osd 0 acting [0,2,1] W size 4096 lat 1050 object 2a1b3c.4184.2_obj-99 ops [create writefull setxattr ...+1][0, 4096]
  rados sent 15:42:10.473 tid 4902 pg 5.0c osd 1 acting [1,0,2] W size 0 lat 610 object .dir.2a1b3c.4184.2.12 ops [call(rgw.bucket_prepare_op)]
  rados sent 15:42:10.474 tid 4903 pg 5.0c osd 1 acting [1,0,2] R size 0 lat 420 object .dir.2a1b3c.4184.2.12 ops [call(rgw.get_bucket_resharding)]
  rados sent 15:42:15.482 tid 4904 pg 5.0c osd 1 acting [1,0,2] R size 0 lat 390 object .dir.2a1b3c.4184.2.12 ops [call(rgw.get_bucket_resharding)]
  rados sent 15:42:15.484 tid 4905 pg 5.1d osd 2 acting [2,0,1] W size 0 lat 810 object .dir.2a1b3c.4184.2.241 ops [call(rgw.bucket_prepare_op)]
  rados sent 15:42:15.486 tid 4906 pg 5.1d osd 2 acting [2,0,1] W size 0 lat 840 object .dir.2a1b3c.4184.2.241 ops [call(rgw.bucket_complete_op)]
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
