# iOS RE notes (DeadCells 3.5.9 arm64)

Ghidra setup + workflow + findings for reverse-engineering the decrypted IPA.
Ghidra install: `/Users/dat/Downloads/ghidra_12.1.3_PUBLIC/` (native `decompile`
for mac_x86_64 was BUILT from source — official 12.1.3 ships no macOS binaries;
source: tag `Ghidra_12.1.3_build`, target `make ghidra_opt`, copy binary to
`Ghidra/Features/Decompiler/os/mac_x86_64/decompile`).

## Headless workflow

```bash
# one-time analysis (done, project saved)
support/analyzeHeadless ~/deadcells-coop-ios/ghidra DeadCells -import "Payload/DeadCells.app/DeadCells" -processor AARCH64:LE:64:AppleSilicon

# run a script on the saved program (fast, no re-analysis)
support/analyzeHeadless ~/deadcells-coop-ios/ghidra DeadCells -process DeadCells \
  -noanalysis -scriptPath ios/re/ghidra-scripts -postScript <Script>.java [args...]
```

Scripts (in `ghidra-scripts/`):
- `ExportRE.java` — full function CSV + string CSV + class-name xrefs + decompile smoke test
- `DecompOne.java <offset> [<offset>...]` — decompile functions (args = offsets, decimal, minus 0x100000000) into `~/deadcells-coop-ios/notes/decomp/`
- `DecompTest.java` — decompiler smoke test. **NOTE: must call `dc.setOptions(new DecompileOptions())` before use or decompileFunction NPEs/times out**
- `RefsTo.java` / `RefsTo2.java` — refs to gameplay method-name strings
- `DumpWindow.java <offsets>` — instruction window dumps around store sites
- `TrackInit.java` — ADRP/ADD/STR mini-simulator over the boot mega-functions
- `ScanInits.java`, `ScanRefs.java`, `DumpClass.java`, `OpDebug.java` — earlier explorations

Outputs live in `~/deadcells-coop-ios/notes/` (large CSVs not committed:
`ghidra-functions.csv` 50,498 fns, `ghidra-strings.csv` 52,230 strings, regenerable).

## Key offsets (image base 0x100000000; runtime = offset + slide of game image)

| offset | what |
|---|---|
| `0x1C814` | `FUN_10101c814` (263KB) — hxcpp class registration: calls `FUN_10051ceb4(classobj, table, name_chars)` per class |
| `0x51CEB4` | `FUN_10051ceb4` — class registration helper (writes into global map `DAT_101c5f000`) |
| `0x3B220` | `FUN_10003b220` (202KB) — global field-name registry: `FUN_10002896c(L"everyFieldName")` for the whole game |
| `0x6DFA8` | `FUN_10106dfa8` (456KB) — static-init mega fn building class tables in BSS `0x1BB4000..0x1C68000` (zero-fill: file has no fn ptrs there) |
| `0xE1D3C0` | `FUN_100e1d3c0` — **dynamic method dispatcher** (interactive entity): `FUN_100023f78(name, L"init"/"kill"/"open"/"rocks", len)` → calls real impls. HOOKED in Tweak.x (0xE1D3C0) to log dynamic calls |
| `0x242208`+ | dispatcher args layout: `{void* name(+8); int len(+0x10); ...}` (UTF-16 code units) |

## hxcpp/HashLink structures learned

- Class name strings exist as UTF-16 constants; registration = `FUN_10051ceb4(x0=32B entry, x1=table, x2=name_chars)` — x0 stride 0x20 in `0x174xxxx` descriptor region, records in `0x177xxxx`, per-record slots at +0x18/+0x40.
- Field-name tables in `0x1A6xxxx-0x1B9xxxx`: 12-byte entries `{chars_ptr, u32 field_id, u32 hash}` (sequential ids 0x5147...). Name→function mapping is filled at runtime into BSS; static file image has no fn pointers there.
- Runtime formula for hooks: `runtime = ghidra_addr − 0x100000000 + slide` (slide of the *game* image, found by scanning dyld images for "DeadCells").

## Method-name anchors (strings, offsets)

`onDamage`@21252934, `onDie`@21252982, `kill`@21252634, `onHit`@21272280,
`update`@21219060, `fixedUpdate`@21255660, `respawn`@21453806, `generate`@21493258,
`spawn`@21543884, `revive`@21315552, class strings: `en.Hero`, `en.Mob`, `en.MobThreat`,
`tool.atk.atkSources.{Hero,Mob,Trap}AttackSource`.

## Next steps (Phase 2)

1. From dispatcher logs on device, pick real gameplay call targets.
2. Find `Mob.onDamage(AttackData)` impl: PC mod (`MonsterSynchronization.Damage.cs`) hooks `dc.en.Mob.onDamage` — locate via the onDamage field-id path or dispatcher trace.
3. Ghost path: `en.Hero` position fields + `h2d.Object` — same technique.
4. Vendor Dobby for standalone mode.
