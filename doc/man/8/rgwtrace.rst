========
rgwtrace
========

-------------------------------------------------------
trace Ceph RADOS Gateway (radosgw) S3 and Swift ops
-------------------------------------------------------

:Version: @VERSION@
:Date: @DATE@
:Manual section: 8


SYNOPSIS
========

| **rgwtrace** [-p <pid>] [-a] [-b|-B] [-l <milliseconds>] [-t <seconds>] [-o [filename]] [-j <filename>] [-i <filename>] [--skip-version-check] [--list] [--list-embedded] [-V] [-h]


DESCRIPTION
===========

**rgwtrace** traces Ceph RADOS Gateway (**radosgw**) requests dynamically and
prints a per-request latency breakdown across scheduling, authentication,
authorization, data transfer, execution, and response completion stages.

It uses entry-only uprobes (no uretprobes) keyed by ``(pid, req_id)``, making
it safe for Beast Boost.Context coroutines without restarting or reconfiguring
**radosgw**. DWARF data for covered Ceph releases can be compiled into the
binary (matched by the **radosgw** ELF build-id), loaded from a JSON file, or
parsed live from local debug symbols.


OPTIONS
=======

-p, --pid <pid>

   Attach uprobes only to the specified **radosgw** process ID (mandatory for
   container-based process tracing)

-a, --all

   Trace all traceable **radosgw** processes on the host (native and
   containerized)

-b, --background

   Trace internal **radosgw** background activities only (gc, lc, reshard,
   objexp, quota, usage, notify)

-B, --with-background

   Trace both foreground client requests and internal background activities

-l, --latency <milliseconds>

   Set request total latency threshold in milliseconds (filtered in-kernel)

-t, --timeout <seconds>

   Set execution timeout in seconds

-o, --output [file]

   Export captured events to CSV (default: rgwtrace_events.csv)

-j, --export-json <file>

   Export DWARF parsing data to a JSON file and exit

-i, --import-json <file>

   Import DWARF info from a JSON file

--skip-version-check

   Skip the version check when importing DWARF JSON (needed when the host and
   container package versions differ)

--list

   List active **radosgw** processes on the host (PID, container status,
   traceability, Ceph version) and exit

--list-embedded

   List the Ceph versions with DWARF data compiled into this binary and exit

-V, --version

   Print version information and exit

-h, --help

   Show this help message


AVAILABILITY
============

**rgwtrace** is part of Cephtrace, a project that delivers various eBPF based ceph tracing tools.
These tools can be used to trace different Ceph components dynamically, without the need to restart
or reconfigure any of the Ceph related services. See https://github.com/taodd/cephtrace/ for more
information.


BUGS
====

Report issues at https://github.com/taodd/cephtrace/issues


SEE ALSO
========

osdtrace (8), radostrace (8), kfstrace (8)
