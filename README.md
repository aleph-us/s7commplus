# s7commplus

Use S7comm-plus from C++20 to read and write symbols in optimized data blocks
on Siemens S7-1200 and S7-1500 controllers. The library also provides a read-only CPU
monitor, change and alarm subscriptions, and a simulator engine. For
classic S7 communication by absolute offset, see [Snap7](https://snap7.sourceforge.net/).

[Aleph ONE Software Engineering LLC](https://devsx.io) is the open-source steward of this project.
See [how to contribute](CONTRIBUTING.md), the [security policy](SECURITY.md)
and the [changelog](CHANGELOG.md).

## Origin and license

We ported [S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver)
by Thomas Wiens from C# to C++. The upstream transport credits Davide
Nardella for work based on Sharp7. The [PLC test sources](tests/data/plc/README.md)
include unchanged upstream programs and a separate fixture for this port.

The library is licensed under **LGPL-3.0-or-later**. See [LICENSE](LICENSE),
[the incorporated GPL terms](gpl.txt) and [NOTICE](NOTICE).
`lgpl-3.0.txt` is an identical copy of `LICENSE` kept for downstream packaging.

This project ships and supports shared libraries only. Both the installed
library and the private codec test library stay shared even with
`BUILD_SHARED_LIBS=OFF`. This is our build policy. Section 4 of the
[LGPL](LICENSE) describes the options for distributing combined works,
including providing the materials needed to relink an application.

## Building and testing

The standalone build needs a C++20 compiler, CMake 3.16 or later and
OpenSSL 3. The tests run offline without a PLC or other Aleph ONE projects.

On Linux, enter the pinned environment with `nix-shell --pure`. On
Windows, use a Visual Studio developer prompt with Ninja and OpenSSL
on the search path. Set `OPENSSL_ROOT_DIR` if needed. Run these commands
from the repository root.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ./stage
```

With CTest older than 3.20, run `ctest --output-on-failure` inside the
build directory instead. The diagnostic client is built in `build/bin`.
To use the installed library, set `CMAKE_PREFIX_PATH` to the installation
prefix. See the [consumer test](tests/consumer/CMakeLists.txt).

```cmake
find_package(s7commplus 1 CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE s7commplus::s7commplus)
```

## Read one counter

The [read-only example](examples/read-counter/main.cpp) reads the
`INT` named `DB_NestedTest.counter` from the [sample program](tests/data/plc/verify/README.md).
Build it against the installed library. These commands use Bash on Linux.

```sh
cmake -S examples/read-counter -B build-example -G Ninja -DCMAKE_PREFIX_PATH="$PWD/stage"
cmake --build build-example
./build-example/read-counter --help
```

On Windows, use the same Ninja build commands in PowerShell. Add
`$PWD\stage\bin` and the OpenSSL DLL directory to your current process's
`PATH` before running `.\build-example\read-counter.exe`.

Use an isolated test instance that already permits this read without a
password. Obtain the SHA-256 fingerprint of its leaf certificate from a
trusted copy, independently of the connection. Pass it as 64 hex digits.
Set `PLC_HOST` and `S7CP_CERT_SHA256` to those values in your shell.

```sh
./build-example/read-counter "$PLC_HOST" "$S7CP_CERT_SHA256"
```

The initial fixture prints `DB_NestedTest.counter = 1234`. An optional
third argument overrides port 102. A different certificate or unexpected
data type stops the example with an error.

## Compatibility and verification

The client uses TLS 1.3. The firmware targets are S7-1500 V2.9 or later
and S7-1200 V4.5 or later with secure communication configured.
The following checks cover different parts of the implementation.

| Environment | Verified | Outside this check |
| --- | --- | --- |
| Linux and Windows CI | Codecs, simulator model, installation, consumer build and example startup | Connections to live equipment |
| C++ simulator | Symbolic reads and writes, changed layouts in an open session, rejection of a stale write and subsequent recovery | How a Siemens CPU handles a live program download |
| PLCSIM Advanced V7, simulated S7-1500 | Symbol reads and writes, block timestamps, diagnostics, mode and clock, DTL round trip, change delivery and alarm registration | Live STEP 7 download, DATE_AND_TIME on the CPU and delivery of an actual alarm |
| Physical S7-1200 and S7-1500 | No hardware qualification claimed | Validate the intended firmware and project before deployment |

We still need to verify whether a live download preserves the session,
reuses member addresses and changes the block timestamps on Siemens CPUs.
See [program changes and write precautions](#address-caching-and-program-downloads).

For password-only login, the client selects the authentication method
from the controller family and reported firmware version.

| Controller | Legacy method | AES-CBC method |
| --- | --- | --- |
| S7-1500 | V2.9 through V3.0 | V3.1 and later |
| S7-1200 | V4.3 through V4.6 | V4.7 and later |
| S7-1200 G2 | — | All recognized G2 versions |
| S7-1507S | V21.9 and later | — |

These [selection rules](src/transport/Transport.cpp) have
[offline tests](tests/test_crypto.cpp) for each family. The S7-1200 rule
recognizes V4.3 and V4.4, but the secure communication target starts at V4.5.

Supplying a user name selects the AES-CBC method for user management.
The controller must support user management.

## Address caching and program downloads

The client keeps the declaration checksum from the type information for
inspection. The access-path checksum has a different meaning. Reads and
writes leave that field at zero.

The first read, write or `find()` loads the address book. `refresh()` loads
it again. `browse()` does the same and also lists the variables, at most
100,000 of them. The size of the PLC program does not limit reads, writes and
`find()`.

With the address book, the client records each data block's interface
modification and load timestamps. A read includes both attributes for each
referenced block, split according to the PLC's request limit. If either
timestamp changes or becomes unreadable, the client discards the batch,
invalidates its address book and reports `Error::ProgramChanged`. A subsequent
read or write rebuilds the address book. If the PLC refuses a whole request,
the results have `refused` set and the message holds the status of the PLC.
The address book stays valid then. It is loaded again when the PLC refuses the
reads of a variable for 10 minutes, also those before a write, because an old
address can be the reason.

Loading the address book fails with `Error::PlcError` if the PLC refuses to
read the timestamps of a data block. Without them, the client would not notice
the next download.

Inputs, outputs, bit memory, timers and counters have no such timestamps. The
PLC may not have them for a data block either. The client cannot see when a
download moves one of these variables. It loads the address book again before

- a read of such a variable, when the address book is 10 minutes old or older.
- a write of such a variable, when the address book is 10 seconds old or older.

Until then, after a download, a read can return the value of another variable
and a write can change another variable. `setRefreshTime()` changes these times.

After a lasting refusal and when the address book is too old, the client loads
it without being asked. If a variable in use has another address, type or array
bounds then, or is gone, the access fails with `Error::ProgramChanged` before
anything is read or written. The next access uses the new address book. After
this error, look up the arrays in use again: the names of their elements depend
on the bounds.

Writes check the referenced blocks before sending any values and check the
affected blocks again before each later chunk. The client never replays a
failed write. Earlier chunks can already have taken effect.

**Suspend writes during program downloads.** The PLC handles the check and
the write as separate requests. A download between them can escape detection.
After downloading, call `refresh()`, check the new layout and recreate any
subscriptions. The timestamp checks cover polling and writes only.

## CPU information, cycle times, mode and clock

`s7cp::Client` reads the order number, firmware and station name with
`cpuInfo()`. `plcStatus()` reports the diagnostic operating mode and
`protectionLevel()` reads effective session protection. `cycleTimes()`
reads the last, shortest and longest cycles, configured minimum and
monitoring limit in a single request. Durations use `std::chrono::nanoseconds`.
Missing diagnostics raise an exception. `s7cp::CpuMonitor` exposes only
these read-only operations over pinned TLS.

`plcStop()` and `plcStart()` each submit one request. Check `plcStatus()`
to confirm the transition. The CPU enforces access rights and selector
restrictions. Check actual state before retrying after a timeout.
`getPLCDateTime()` and `setPLCDateTime()` use UTC nanoseconds since the
Unix epoch.

The CPU diagnostics were exercised on an S7-1500 in PLCSIM Advanced V7.
Support may vary with firmware. The library does not implement arbitrary
classic SZL queries or program block transfer.

## Layout

```
include/s7cp/      public API (Client, tags, values, errors)
src/core/          byte buffer, VLQ, S7comm-plus framing and reassembly
src/transport/     socket, TPKT/COTP, TLS 1.3 channel, transport
src/proto/         PDUs, value codecs, type-info parsing, object ids
src/client/        s7cp::Client and s7cp::CpuMonitor
src/server/        simulation protocol engine with host-provided sockets
tools/s7cp-cli/    command line client for diagnostics
examples/          read-only client for the installed library
tests/             unit tests, no PLC needed
tests/data/plc/    TIA Portal sources of the test programs
```

## Diagnostics

`s7cp-cli` connects to a PLC and runs one command.

```sh
s7cp-cli connect <plc> [port]
s7cp-cli listdb <plc> [port]
s7cp-cli browse <plc> [port]
s7cp-cli read <plc> <symbol> [port]
s7cp-cli write <plc> <symbol> <value> [port]
s7cp-cli ping <plc> [port]
s7cp-cli typeinfo <plc> [port] [outfile]
```

Set `S7CP_CERT_SHA256` to the SHA-256 fingerprint of the PLC leaf
certificate. Confirm it against a trusted copy before connecting. The client
rejects missing or mismatched pins before sending credentials. Use a new
pin after replacing the certificate.

The password and user name come from the environment variables
`S7CP_PASSWORD` and `S7CP_USERNAME`. `S7CP_TRACE=1` prints a protocol trace to
stderr.

## Calendar tags and structure members

Read and write a complete `DTL` or `DATE_AND_TIME` using `Value::i` in
nanoseconds from midnight on 1970-01-01 on the PLC calendar. No time zone
conversion is applied. This is independent of the CPU clock operations.
Use `ValueType::DTL` or `ValueType::DateAndTime` to match the destination.

```cpp
auto stamp = client.read("Line.Stamp");
if (stamp.type == s7cp::ValueType::DTL)
{
    stamp.i = 1709164800123456789LL;
    client.write("Line.Stamp", stamp);
}
```

DTL supports nanoseconds through 2262-04-11 23:47:16.854775807. A write
first reads the packed interface timestamp from the same tag. DATE_AND_TIME
requires exact milliseconds in 1990 through 2089. Invalid dates, precision
loss and out-of-range writes are errors.

For arrays of structures, use individual symbols such as
`Line.Stands[3].Speed`. One write request can batch multiple members.
Whole-array structure transfers and atomic multi-member writes are unsupported.

## Change and alarm subscriptions

On a connected client, subscribe to changes and alarm transitions independently.
Call `waitNotification` to receive the next delivery on either subscription.

```cpp
const auto values = client.subscribe({"Line.Count", "Line.Stamp"}, 100);
const auto alarms = client.subscribeAlarms();
s7cp::Notification event;
while (client.waitNotification(event, 1000))
{
    // Check event.gap before consuming the next update.
    // Inspect event.changes by symbol and event.alarms by alarm ID.
}
client.unsubscribe(values);
client.unsubscribe(alarms);
```

The PLC samples at the requested interval in milliseconds. Transitions
between samples can be missed. Each change includes a value or an individual
read error. Alarm deliveries include transition, identifiers, state and
available localized texts. Alarm acknowledgement is outside this API.

The wait returns false on idle timeout, also when a delivery has come only in
part. The next call goes on with it. Transport failures throw. The wait pings
the PLC when nothing has arrived from it for six times the connection timeout
(30 s by default), and throws if it does not answer. A wait of 0 never pings,
so a loop that only polls must call `ping()` itself.

Calls on one session must be serialized. Replies to ordinary reads and writes
can arrive interleaved with notifications, which are queued until consumed.
Consume deliveries regularly to renew credits. The client limits a session
to 16 subscriptions, 1024 symbols per subscription and a pending queue of
256 deliveries or 8 MiB. The PLC may impose lower limits. Reconnect and
resubscribe after losing the session. A new session starts with an empty queue.

PLCSIM Advanced V7 with the S7-1500 test program verified a full DTL
round trip, change delivery across credit renewal, and alarm registration
and removal. The test program lacks a DATE_AND_TIME tag and did not emit
an alarm. The bundled simulator tests cover those payloads.
