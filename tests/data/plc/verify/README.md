# Live-verification sources (nested browse + composite decode)

TIA Portal external sources for a datablock that exercises everything the
nested-symbol expansion and composite value decode added: UDT members, inline
and doubly-nested structs, 1-dim/multi-dim arrays (incl. Bool arrays for the
BBOOL id padding), an array of UDTs, String/WString, a DTL and an IEC_TIMER.

## Import into TIA Portal

1. Project tree → **External source files** → *Add new external file* — add
   **`UT_Point.udt` first**, then `DB_NestedTest.db` (the DB references the
   UDT, so the type must exist before the DB is generated).
2. Right-click each file → **Generate blocks from source**.
3. Compile and download to the PLC / PLCSIM instance.

## Verify with s7cp-cli

Set `S7CP_CERT_SHA256` to the independently verified PLC certificate fingerprint.
Check that the engineering tool imports the source as UTF-8 so the WString
`MötörTest` is preserved.

```sh
s7cp-cli browse <plc-ip>            # must list DB_NestedTest.* leaf symbols,
                                    # e.g. DB_NestedTest.point.x,
                                    #      DB_NestedTest.geo.depth.a,
                                    #      DB_NestedTest.arr_md[11,22],
                                    #      DB_NestedTest.arr_udt[2].scale
s7cp-cli read <plc-ip> DB_NestedTest.counter        # expect 1234
s7cp-cli read <plc-ip> DB_NestedTest.stamp          # expect 1784550896789000000 ns
s7cp-cli read <plc-ip> DB_NestedTest.stamp.YEAR     # expect 2026 when the CPU exposes DTL members
s7cp-cli read <plc-ip> DB_NestedTest.geo.depth.b    # expect 0xCAFE
s7cp-cli read <plc-ip> "DB_NestedTest.arr_md[11,22]" # expect 6
```

The `BEGIN` section of `DB_NestedTest.db` is the source of truth for every
expected value.
