# radostrace

**radostrace** is an eBPF-based tool for tracing librados-based Ceph client operations in real-time. It provides detailed per-IO performance metrics without requiring any Ceph service restarts or configuration changes.

## Overview

radostrace attaches to librados client processes and traces every operation sent to the Ceph cluster, capturing:
- Which process and client is performing the operation
- Target pool, placement group (PG), and OSD acting set
- Operation type (read/write), size, offset, length, and latency
- Object name and detailed OSDOp type 

### Use Cases

Run radostrace on machines acting as Ceph clients:
- **Virtual machines** with Ceph RBD volumes attached
- **OpenStack services** (Cinder volume service, Glance image service)
- **RGW gateway servers** (RADOS Gateway)
- **Custom applications** using librados libraries
- **Kubernetes nodes** with RBD persistent volumes

### What You Can Learn

- Identify slow I/O operations and those OSDs contributed to the high latency IOs
- Quickly pinpoint the underperformed OSDs in the cluster (refer [Analysis Tools](analyze-radostrace.md))
- Understand I/O patterns (random vs sequential, read vs write, 4k aligned or unaligned IO)
- Monitor object-level access pattern

## Quick Start

### With Pre-built Binary (Ubuntu)

radostrace ships with DWARF data for many Ceph releases **compiled into the
binary** (keyed by the `libceph-common.so.2` ELF build-id), so for covered
versions no DWARF download or debug symbols are needed - including clients
running in containers or snaps:

```bash
# Download radostrace
wget https://github.com/taodd/cephtrace/releases/latest/download/radostrace
chmod +x radostrace

# Discover the Ceph client processes on this host
sudo ./radostrace --list
#  PID        Container   Traceable   Ceph Version             Executable Path
#  --------------------------------------------------------------------------------
#  3134       yes         yes         17.2.9-0ubuntu0.22.04.2  /snap/lxd/.../qemu-system-x86_64
#  5340       yes         yes         2:17.2.6-0.el8           /usr/bin/ceph-exporter

# Trace one client (e.g. a VM's qemu process)
sudo ./radostrace -p 3134
```

Use `./radostrace --list-embedded` to see all Ceph versions with compiled-in
DWARF data. If your version is not embedded (`Traceable = no` in `--list`),
fall back to a DWARF JSON file (`-i`) or debug symbols (below).

### With a DWARF JSON File

```bash
# Check your librados version
dpkg -l | grep librados

# Download matching DWARF file
wget https://raw.githubusercontent.com/taodd/cephtrace/main/files/ubuntu/radostrace/17.2.9-0ubuntu0.22.04.3_dwarf.json

# Start tracing all librados clients
sudo ./radostrace -i 17.2.9-0ubuntu0.22.04.3_dwarf.json
```

### With Debug Symbols Installed (when no matching DWARF JSON file)

```bash
# Install debug symbols
sudo apt-get install librados2-dbgsym librbd1-dbgsym

# Run radostrace (will auto-parse DWARF data)
sudo ./radostrace
```

## Command-Line Options

```
-p, --pid <pid>            Attach uprobes only to the specified process ID
                           (mandatory for container-based process tracing)
-t, --timeout <seconds>    Run for specified duration then exit
-i, --import-json <file>   Import DWARF data from JSON file
-j, --export-json <file>   Export DWARF data to JSON (default:
                           radostrace_dwarf.json) and exit
-o, --output <file>        Also export captured events to CSV (default:
                           radostrace_events.csv)
--skip-version-check       Skip version compatibility check when importing
--list                     List client processes using libceph-common (PID,
                           container status, traceability, version) and exit
--list-embedded            List Ceph versions with DWARF data compiled into
                           this binary and exit
-V, --version              Print version information and exit
-h, --help                 Show help message
```

### Examples

#### Discover client processes
```bash
sudo ./radostrace --list
```

#### Trace all librados clients
```bash
sudo ./radostrace
```

#### Trace a specific process
```bash
# Find the process ID for a VM (or use --list)
ps aux | grep qemu-system

# Trace that specific VM
sudo ./radostrace -p 12345
```

#### Trace for a limited time
```bash
# Trace for 60 seconds then exit
sudo ./radostrace -t 60
```

#### Export events to CSV while tracing
```bash
sudo ./radostrace -p 12345 -o events.csv
```
The CSV has the same columns as the terminal output, with `object[ops]` split
into `object`, `ops`, `offset` and `length`, plus a `resent` flag (`1` for a
superseded attempt that was resent, `0` otherwise):
`pid,client,tid,pool,pg,acting,WR,size,latency,Complete,object,ops,offset,length,resent`.

#### Use DWARF JSON file
```bash
sudo ./radostrace -i /path/to/radostrace_dwarf.json
```

#### Generate DWARF JSON file
```bash
# Requires debug symbols installed
sudo ./radostrace -j radostrace_dwarf.json
```

#### Trace containerized process
```bash
# Discover containerized clients (Container column = yes)
sudo ./radostrace --list

# Embedded DWARF data is matched by the in-container library's build-id,
# so for covered versions this just works:
sudo ./radostrace -p 12345

# For versions without embedded data, import a JSON matching the
# *container's* Ceph version and skip the host version check:
sudo ./radostrace -p 12345 -i dwarf.json --skip-version-check
```

## Output Format

### Example Output

```
     pid  client     tid  pool  pg     acting            w/r    size  latency   Complete     object[ops][offset,length]
   19015   34206  419357     2  1e     [1,11,121,77,0]     W        0     887          1     rbd_header.374de3730ad0[watch ]
   19015   34206  419358     2  1e     [1,11,121,77,0]     W        0    8561          1     rbd_header.374de3730ad0[call ]
   19015   34206  419359     2  39     [0,121,11,77,1]     R     4096    1240          1     rbd_data.374de3730ad0.0000000000000000[read ][0, 4096]
   19015   34206  419360     2  39     [0,121,11,77,1]     R     4096    1705          1     rbd_data.374de3730ad0.0000000000000000[read ][4096, 4096]
   19015   34206  419361     2  39     [0,121,11,77,1]     R     4096    1334          1     rbd_data.374de3730ad0.0000000000000000[read ][12288, 4096]
   19015   34206  419362     2  2b     [77,11,1,0,121]     R     4096    2180          1     rbd_data.374de3730ad0.00000000000000ff[read ][4128768, 4096]
```

### Column Descriptions

Each row represents one I/O operation sent from the client to the Ceph cluster:

| Column | Description | Example | Notes |
|--------|-------------|---------|-------|
| **pid** | Client process ID | 19015 | The Linux process ID of the application |
| **client** | Ceph client global ID | 34206 | Unique identifier assigned by the Ceph cluster |
| **tid** | Transaction/operation ID | 419357 | Incrementing counter for each operation |
| **pool** | Pool ID | 2 | Numeric ID of the target pool |
| **pg** | Placement group ID | 1e | Combined with pool forms full PG (2.1e) |
| **acting** | OSD acting set | [1,11,121,77,0] | OSDs handling this PG (primary first) |
| **w/r** | Operation type | R or W | Read (R) or Write (W) |
| **size** | Operation size in bytes | 4096 | Data size being read/written (0 for metadata ops) |
| **latency** | Attempt latency | 1240 | Per-attempt latency in microseconds (μs). For `Complete=1` this is send-to-reply time for the completing attempt; for a resent attempt (`Complete=0`, `[resent]`) this is how long the prior attempt waited before being resent; for an op still in flight at shutdown (`Complete=0`, no `[resent]`) this is how long the current attempt had been outstanding when tracing stopped |
| **Complete** | Reply seen | 1 or 0 | 1: the reply arrived while tracing. 0: either the attempt was superseded by a resend (marked with `[resent]` on stdout and `resent=1` in CSV) or the op was still in flight when radostrace stopped (Ctrl-C or `-t` timeout, `resent=0`); see [Incomplete Operations](#incomplete-operations) |
| **object** | Object name and operations | rbd_data....[read][0, 4096] | Object name, operation type, offset, length. Up to 3 ops are listed; a request carrying more ends with a truncation count, e.g. `[create setxattr setxattr ...+9]` |

### Understanding the Output

#### Operation Types
- **Read (R):** Data read from the cluster
- **Write (W):** Data written to the cluster

#### Special Operations
Operations with size 0 are typically metadata operations:
- `watch` - RBD image watch operation (for change notifications)
- `call` - Class method calls (e.g., RBD header operations)
- `stat` - Object stat operations
- `create` - Object creation

#### Incomplete Operations
Normally, completed rows printed while tracing runs have `Complete=1`, emitted
when the reply arrives. Two situations produce rows with `Complete=0`:

1. **Resent attempts (emitted while tracing):** If the client resends an
   in-flight `(client, tid)` (for example across a PG peering interval or OSD
   change), radostrace immediately emits the superseded attempt with
   `Complete=0`, `latency` set to how long that attempt waited before the
   resend, and a trailing `[resent]` marker on stdout (`resent=1` in CSV). The
   retried attempt is then tracked fresh and emits its own `Complete=1` row
   once answered (or a shutdown-time `Complete=0` row if still outstanding).
2. **In-flight ops at shutdown:** When radostrace stops, on Ctrl-C or when the
   `-t` timeout expires, it prints one row for every op that was sent but has
   not been answered yet, with `Complete=0` (without `[resent]`; `resent=0` in
   CSV) and `latency` set to how long the current attempt has been outstanding
   so far.

On a healthy cluster, shutdown-time `Complete=0` rows are just the client's
queue depth worth of in-flight ops, with latencies similar to the completed
rows. An op that has been outstanding for seconds is stuck somewhere; its
`acting` set tells you which OSDs to look at:

```
     pid  client     tid  pool  pg     acting     w/r    size  latency   Complete     object[ops][offset,length]
   19015   34206  421811     2  12     [0,1,2]      W     4096  3028342          0     rbd_data.374de3730ad0.0000000000000041[write ][0, 4096]
   19015   34206  421813     2  1c     [0,1,2]      W     4096  3025218          0     rbd_data.374de3730ad0.0000000000000043[write ][0, 4096]
```

Nothing but rows is written to stdout, so `grep ' 0     '` combined with
`grep -v '\[resent\]'` (or filtering `Complete == 0` and `resent == 0` in CSV)
isolates ops still outstanding at shutdown, while `grep '\[resent\]'` (or
`resent == 1` in CSV) selects superseded retry attempts.

#### Acting Set
The first OSD in the acting set is the **primary OSD**. The client sends all operations to the primary, which then coordinates with replicas.

Example: `[1,11,121,77,0]`
- Primary OSD: 1
- Replica OSDs: 11, 121, 77, 0

#### Latency Analysis
Latency values are in **microseconds (μs)**:
- `1000 μs` = 1 millisecond (ms)
- `1000000 μs` = 1 second (s)

Typical latencies:
- **Good:** < 1000 μs (< 1ms) for SSD-backed pools
- **Moderate:** 1000-5000 μs (1-5ms)
- **Concerning:** > 10000 μs (> 10ms)
- **Poor:** > 100000 μs (> 100ms)

#### Object Name Patterns

**RBD volumes:**
- Header: `rbd_header.<image_id>`
- Data: `rbd_data.<image_id>.<object_number>`

**RGW objects:**
- Various patterns depending on object type
- Shadow objects, multipart uploads, etc.

**CephFS data:**
- `<inode_number>.<object_sequence>`

### Interpreting Results

#### Example 1: Sequential Read Workload
```
   19015   34206  100001     2  39     [0,121,11]     R     4096    1200          1     rbd_data.abc.0000000000000000[read][0, 4096]
   19015   34206  100002     2  39     [0,121,11]     R     4096    1150          1     rbd_data.abc.0000000000000000[read][4096, 4096]
   19015   34206  100003     2  39     [0,121,11]     R     4096    1180          1     rbd_data.abc.0000000000000000[read][8192, 4096]
```
- Same object, sequential offsets (0, 4096, 8192)
- Consistent low latencies (~1.2ms)
- Good performance

#### Example 2: Random Read with Hot Spot
```
   19015   34206  100001     2  39     [0,121,11]     R     4096     500          1     rbd_data.abc.000000000000001f[read][16384, 4096]
   19015   34206  100002     2  2a     [5,99,33]      R     4096   120000          1     rbd_data.abc.0000000000000042[read][0, 4096]
   19015   34206  100003     2  39     [0,121,11]     R     4096     520          1     rbd_data.abc.000000000000001f[read][20480, 4096]
```
- Object `1f` has low latency (~500μs) - likely cached
- Object `42` has high latency (120ms) - possible slow disk or PG issue
- Different PGs have different performance

#### Example 3: Write Operations
```
   19015   34206  200001     2  1a     [10,22,33]     W    65536    8500          1     rbd_data.xyz.0000000000000010[write][0, 65536]
```
- 64KB write (65536 bytes)
- 8.5ms latency
- Must replicate to all OSDs in acting set

## Common Usage Scenarios

### Scenario 1: Troubleshooting Slow VM

```bash
# On the host that the VM is running
sudo ./radostrace -p <pid of the vm> -t 300 > /tmp/radostrace_output.txt

# Look for operations with high latency (over 100ms) values
awk '$9 > 100000' /tmp/radostrace_output.txt
```

### Scenario 2: Monitoring OpenStack Cinder

```bash
# Find Cinder volume service process
ps aux | grep cinder-volume

# Trace that specific process
sudo ./radostrace -p <PID>
```

### Scenario 3: Analyzing RGW traffic 

```bash
# Trace RGW gateway
sudo ./radostrace -p $(pgrep radosgw) -t 300 > rgw_trace.log

# Analyze object access patterns later
# Look for frequently accessed objects, large transfers, etc.
```

## Man Page

For detailed command-line reference:
```bash
man radostrace
```
Or see: [radostrace.8](man/8/radostrace.rst)

## See Also
- [Analysis Tools](analyze-radostrace.md) - Automated analysis scripts
