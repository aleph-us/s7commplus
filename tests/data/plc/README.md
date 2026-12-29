# PLC test-program sources

TIA Portal source files (`.db` datablocks, `.scl` blocks) for generating a test
program that contains every datatype, with min/max and sample values per type.

The 29 files under `s7-1200/` and `s7-1500/` match the [S7CommPlusDriver
test sources](https://github.com/thomas-v2/S7CommPlusDriver/tree/dbd61e447c7aaf4486cf1f1fe0201212a6bd93c8/plc)
by Thomas Wiens byte for byte. The [additional fixtures](verify/README.md)
in `verify/` belong to this C++ port. See the [project notices](../../../NOTICE).

The fixtures support two kinds of tests.

1. **Unit tests** (`test_values.cpp`) parse the `DB_*.db` files and use the
   declared min/max/test values as the datatype matrix for scalar
   encode/decode round-trips. No PLC needed.
2. **Integration tests** import the sources into TIA Portal, download to an
   isolated test PLC or PLCSIM Advanced, then read variables with `s7cp-cli` and
   compare against the values in the `BEGIN` sections.

Note: the S7-1200 set is smaller than the S7-1500 set (no
`FB_ParameterTypes*`) because the 1200 does not support all 1500 datatypes.
