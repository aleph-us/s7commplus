# s7commplus

C++ client for the Siemens **S7comm-plus** protocol: symbolic (tag based)
access to **optimized data blocks** on S7-1200/1500 PLCs. It browses the
symbolic address book of the PLC and reads and writes variables by name,
without turning off block optimization on the PLC.

Classic S7 communication by absolute offset (S7-300/400, non-optimized blocks)
is not covered here; that is what `snap7` is for.

## Origin and license

The protocol implementation is taken from the C# project
[S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver) by Thomas
Wiens and rewritten in C++. The PLC test programs in `tests/data/plc/`
(except `verify/`) are taken from that project unchanged.

As a derivative work this library is licensed under the **LGPL-3.0** (see
`lgpl-3.0.txt` and `gpl.txt`). It MUST be built and linked as a shared
library. Codec tests use a separate, uninstalled shared library to
exercise private interfaces without embedding the implementation in an
executable. Both targets stay shared even with `BUILD_SHARED_LIBS=OFF`.

## Supported PLCs

Connections always run over TLS 1.3, so the PLC needs firmware with secure
communication:

- S7-1500 from firmware V2.9
- S7-1200 from firmware V4.5

Older firmware is not supported. Access-protected PLCs are supported by
password legitimation on connect: the legacy method (firmware V2.9 - V3.0) and
the new AES-CBC method (firmware V3.1 and newer) are selected automatically
from the firmware the PLC reports. A user name selects the login with user
management (firmware V3.1 and newer).

## CPU information, cycle times, mode and clock

The Plus client uses the same pinned TLS session for CPU requests and
symbolic access. On the POCO side, call `S7PlusClient::cpuInfo()` for
the order number, firmware and station name. `plcStatus()` reads the
current operating mode from CPU diagnostics. An intermediate mode maps
to `PLCStatus::Unknown`. A failed request raises a client exception.
`ping()` reports the effective session protection level.

Call `cycleTimes()` on either client to read the last, shortest and longest
program cycles and the configured minimum and monitoring time. One
nonrecursive Explore request selects the five execution unit attributes.
The durations use `std::chrono::nanoseconds`. Missing timings raise an exception
so a failed read cannot be mistaken for a zero-duration cycle.

`plcStop()` and `plcStart()` each submit one request. Check `plcStatus()`
to confirm the transition. Acknowledgment alone does not establish the
current mode. The CPU enforces access rights and selector restrictions.
Do not retry a control request after a timeout without checking state.

`getPLCDateTime()` and `setPLCDateTime()` use UTC. The POCO interface
uses `Poco::DateTime` with microsecond precision. The underlying
`s7cp::Client` uses nanoseconds since the Unix epoch. The POCO method
`setPLCSystemDateTime()` copies the computer's current UTC time to the PLC.

Watch uses the separate read-only `s7cp::CpuMonitor` interface. Set
`s7.protocol` to `s7plus` and enter the independently verified SHA-256
certificate fingerprint in `s7.certificateSha256`. Watch identifies the
station and collects operating mode and protection. The S7_Cycle module
displays fractional milliseconds and alerts when the longest cycle exceeds
80% or 95% of the monitoring time. Classic S7 remains the default.

The [opt-in PLCSIM exercise](../testsuite/plcsim/README.md) covers
operating mode and clock changes. These operations were verified on an
S7-1500 instance in PLCSIM Advanced V7. CPU diagnostics can vary with
firmware. This interface does not implement arbitrary classic SZL queries
or block transfer.

## Layout

```
include/s7cp/      public API (Client, tags, values, errors)
src/core/          byte buffer, VLQ, S7comm-plus framing and reassembly
src/transport/     socket, TPKT/COTP, TLS 1.3 channel, transport
src/proto/         PDUs, value codecs, type-info parsing, object ids
src/client/        s7cp::Client (browse / read / write by symbol)
tools/s7cp-cli/    command line client for diagnostics
tests/             unit tests, no PLC needed
tests/data/plc/    TIA Portal sources of the test programs
```

## Diagnostics

`s7cp-cli` connects to a PLC and runs one command:

```sh
s7cp-cli connect <plc>
s7cp-cli listdb <plc>
s7cp-cli browse <plc>
s7cp-cli read <plc> <symbol>
s7cp-cli ping <plc>
```

Set `S7CP_CERT_SHA256` to the SHA-256 fingerprint of the PLC leaf
certificate. Confirm it against a trusted copy before connecting. The client
rejects missing or mismatched pins before sending credentials. Use a new
pin after replacing the certificate.

The password and user name come from the environment variables
`S7CP_PASSWORD` and `S7CP_USERNAME`. `S7CP_TRACE=1` prints a protocol trace to
stderr.

## Limitations

- Packed system types (DTL, DATE_AND_TIME) and arrays of Struct are not
  writable.
- No subscriptions or alarms: values are polled.
