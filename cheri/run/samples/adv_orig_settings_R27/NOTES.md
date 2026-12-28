# CVE-2026-12634, settings_nvs_load

- Faulting access: `subsys/settings/src/settings_nvs.c:195`, `name[rc1] = '\0';` (write of one byte, value 0).
- Object: `char name[SETTINGS_MAX_NAME_LEN + SETTINGS_EXTRA_LEN + 1]` (line 129), stack, 64 + 9 + 1 = 74 bytes in both builds.
- Read length is bounded: line 157 asks `nvs_read` for `sizeof(name)` bytes, and `nvs.c:1266` copies `MIN(len, stored)`.
  `nvs_read` returns the stored length (`nvs.c:1290`), so `rc1` can exceed 74. No fix is present in the port.
  The only out-of-bounds write is `name[rc1]`.
- Path: public `settings_load()` -> `settings_load_subtree` -> `csi_load` = `settings_nvs_load`. No source file is compiled
  into the application.
- Setup by main.c: `settings_subsys_init`, `settings_register` (handler "a"), `settings_save_one("a/b")`, then the name
  entry 0x8001 is overwritten with `nvs_write` on the file system returned by `settings_storage_get`. The value entry is 1 byte.
- `settings_load_subtree` holds `settings_lock` around the load (settings_store.c:56-61), so there is one crafted case per
  boot: build with `-DEXTRA_CFLAGS=-DCRAFT=1` and `-DEXTRA_CFLAGS=-DCRAFT=2`.

| case | input (name length) | offset written | bytes past end | access | integer | pure-capability |
|------|---------------------|----------------|----------------|--------|---------|-----------------|
| B1 | 3 (`a/b`) | name[3] | inside | write | no trap | no trap |
| B2 | 73 | name[73] | inside (last byte) | write | no trap | no trap |
| C1 (CRAFT=1) | 74 | name[74] | 1 (the byte at offset 74) | write | no trap | trap |
| C2 (CRAFT=2) | 100 | name[100] | 1 byte, 26 past the last element | write | no prediction | trap |

- Pure-capability: the array is indexed with a variable, so the access goes through a capability bounded to 74 bytes
  (small lengths are exact). Expected mepc inside `settings_nvs_load`; `return` stays -9999.
- Integer: offset 74 is expected to hit padding or a neighbouring local. Offset 100 may hit a saved register or the
  return address of the frame (one byte set to 0), which depends on the frame layout.
- Expected `handler_calls`: 1 in B1 and B2; 0 in a trapped case.

## Non-default settings
`ASSERT=n`, `FLASH=y`, `FLASH_PAGE_LAYOUT=y`, `FLASH_SIMULATOR=y`, `FLASH_SIMULATOR_STATS=n` (statistics only, not a
check), `FLASH_MAP=y`, `NVS=y`, `SETTINGS=y`, `SETTINGS_NVS=y`, `MAIN_STACK_SIZE=16384`. `app.overlay` adds a
`zephyr,sim-flash` node (32 KiB, erase 4096, write 4) with `storage_partition`; neither board has a flash controller node
of its own.

## Build and run risks (not built)
- NVS, flash map and the flash simulator have not been exercised on this CHERI port: compile errors or a capability fault
  in them are possible. If a benign case traps, check mepc before reading anything into the crafted case.
- `storage_partition` must be picked up by the flash map from a root-level simulated controller (same layout as the
  overlays of tests/subsys/llext and boards/qemu/x86).
