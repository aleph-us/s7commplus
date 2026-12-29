# Changelog

## 1.0.0 — 2026-12-29

First public source release of s7commplus, a C++20 library for symbolic
access to Siemens S7-1200 and S7-1500 controllers. The source is available
under [LGPL-3.0-or-later](LICENSE). See the [build instructions](README.md#building-and-testing)
and the [read-only example](README.md#read-one-counter).

### Features

- C++20 shared library, exported CMake target, diagnostic CLI and read-only
  counter example for the installed library.
- Symbolic reads and writes for optimized data blocks, including nested
  members, indexed elements, DTL and DATE_AND_TIME values.
- TLS 1.3 connections with certificate pinning, bounded socket waits and
  explicit errors when the client detects a changed block layout.
- Read-only CPU monitor with cycle times and diagnostics. The full client
  also supports CPU mode and clock operations, change subscriptions and
  alarm notifications.
- Simulator protocol engine for host-provided sockets and data, with
  offline tests and sample TIA Portal source files.

### Verification limits

See the [verification matrix](README.md#compatibility-and-verification).
Physical PLC qualification and live STEP 7 downloads remain open. Suspend
writes during program changes and check the layout before resuming.
