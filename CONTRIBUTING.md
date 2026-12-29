# Contributing to s7commplus

For a suspected security problem, use the [private reporting process](SECURITY.md).
For other bugs, open an issue with the library revision, operating system,
compiler, OpenSSL version, expected result and actual result. For PLC issues,
give the controller family, firmware and the smallest synthetic example that
demonstrates the behavior. Indicate whether it came from the C++ simulator,
PLCSIM or physical hardware.

## Preparing a change

1. Start a branch from `main`. Describe any change to the public API, wire
   behavior, build requirements or compatibility. Keep independent fixes separate.
2. Follow the [POCO C++ conventions](https://github.com/pocoproject/poco/blob/main/CODING_STYLE.md).
   Use tabs, braces on their own lines and documentation comments after
   declarations. Keep implementation details private to the shared library.
3. Add an offline regression test for a behavioral change. Use a bounded
   condition or event instead of a fixed delay. Keep PLC access opt-in.
   Use synthetic fixtures and an isolated simulator for manual tests.
4. Use only material you can contribute under [LGPL-3.0-or-later](LICENSE).
   Preserve existing notices. Document the origin, revision, license and
   changes for any imported code or fixture. Keep customer projects,
   addresses, credentials, certificates and production logs out of the repository.
5. Update the relevant examples, documentation and [changelog](CHANGELOG.md).
   Describe outstanding hardware checks explicitly.

## Verifying the installed library

Follow the [build instructions](README.md#building-and-testing) through
installation. From the repository root, run the following in the same
environment with Bash on Linux or PowerShell on Windows. On Windows put
the installed DLL directory and OpenSSL DLLs on the process search path.

```sh
cmake -S tests/consumer -B build-consumer -G Ninja -DCMAKE_PREFIX_PATH="$PWD/stage"
cmake --build build-consumer
ctest --test-dir build-consumer --output-on-failure
```

The consumer checks that CMake imported a shared library. It exercises the
installed API and builds the counter example without connecting to a PLC.

In your pull request, list what you tested, what remains unverified, and
any effect on access permissions, writes or failure recovery. Maintainers
review the change and the Linux and Windows results before merging.
