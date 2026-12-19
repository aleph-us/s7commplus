# PLC test-program sources

TIA Portal source files (`.db` datablocks, `.scl` blocks) for generating a test
program that contains every datatype, with min/max and sample values per type.

The S7-1200 and S7-1500 sets are unchanged from S7CommPlusDriver.
The verify directory contains additional fixtures for this C++ port.

Used two ways:

1. **Unit tests** (`test_values.cpp`) parse the `DB_*.db` files and use the
   declared min/max/test values as the datatype matrix for scalar
   encode/decode round-trips. No PLC needed.
2. **Integration testing**: import the sources into TIA Portal, download to a
   PLC or PLCSIM Advanced, then browse/read every variable with `s7cp-cli` and
   compare against the values in the `BEGIN` sections.

Note: the S7-1200 set is smaller than the S7-1500 set (no
`FB_ParameterTypes*`) because the 1200 does not support all 1500 datatypes.
