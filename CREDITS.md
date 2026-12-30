# Credits

Meridian is licensed under `GPL-3.0-only` (see `LICENSE`). Upstream components and bundled third-party assets retain their respective copyrights and license notices.

## Upstream projects

### LUNA Benchmark Studio

Meridian (called Dora Bench until v0.2.0-rc3a) grew out of [LUNA Benchmark Studio](https://github.com/ScikuVRC/luna-benchmark-studio) by **ScikuVRC**.

### VIrage (`GPL-3.0-or-later`)

Upstream repository: <https://github.com/VIrage-bench/VIrage>

Freecam flights in Meridian v0.2 and v0.3 ran on [VIrage](https://github.com/VIrage-bench/VIrage) by **The VIrage Team** (`GPL-3.0-or-later`) and a port of it (through Meridian's vIrager fork and its later Rust port). Meridian v0.4.0 replaced that runtime, its DLL, and its tracks with `meridian-runner` and new camera paths, while keeping compatibility code in the desktop app to open and check saved v0.2/v0.3 results (see [docs/legacy-flights.md](docs/legacy-flights.md) and [runner/CREDITS.md](runner/CREDITS.md#legacy-result-compatibility)).

In addition, the initial `meridian-city` track structure (commit `59a5724`) was modeled on `virage-reference` from VIrage — using the same six zone kinds in the same order, with the same durations (60/60/60/51/46/172 s) and day/night transitions — while using different camera paths that have since been moved.

### DatUub/activity-workbench (`GPL-3.0-or-later`)

Upstream repository: <https://github.com/DatUub/activity-workbench>

Commit `14bd340` (`2026-12-22`, *Add freecam flights, pre-checks and a log check, bump to v0.1.2-rc10*) brought in preflight, parity, family detection, and audit logic and tables adapted from `DatUub/activity-workbench` (`GPL-3.0-or-later`). Meridian modified these files between `2026-12-22` and `2026-12-29` (GPL-3.0 §5(a)):

- **`src-tauri/src/preflight.rs`** (modified `2026-12-22`–`2026-12-28`): two-pass PE probe (`probe_exe`, `scan_binary`, `record_suffix_hit`, 5 env suffixes, `_LARP` rule, `d3d12core`/`sdl3` checks), read-only mod-scan rules (`TrueKeys`, `ViceRPF`, leftover `virage.dll`/`benchflight.asi`, warning-only `or_loader.dll`), family runtime rules (`xeleration.exe`, `VODKA_RUNTIME_FOLDERS`, `cnf`/`tequila`), `engine_exe_score` / `excluded_stem`, launcher names, and PE/mod scan limits.
- **`src-tauri/src/freecam.rs`** (modified `2026-12-22`–`2026-12-29`): 42-prefix partition (`VICTORY_LINE_PREFIXES` + `OTHER_FAMILY_PREFIXES`), `effective_cap` / `frame_rate_rule` / `write_title_settings`, `environment()` overrides (`RR`, `DRAW_SCALE`, `CROWD_DENSITY`, `TRAFFIC_DENSITY`, removing `NO_MODS`), picture locks, and VIrage `run.json`/CSV alias parsing (`frames_lows`).
- **`src-tauri/src/audit.rs`** (modified `2026-12-22`–`2026-12-29`): `alias_of`, schema v1 `"activity/gate-receipt"`, kit4 non-strict G1 drop policy + `draws_skipped_while_pipeline_made` + 4-branch `shortcut_draw` + `cold_cache_wiped` HOLD, G2 `updates_without_source`/`copies_without_source` + 8-item missing list, G3 Tequila unmet-wait WARN rule, G4 strict-adjacent indirect drop + both-nonzero rule, Item 5 generic FG regex + unconfirmed HOLD, `value_ok` / LOD / `harmless` helpers, noise tokens, key aliases, the `classify_crash` branch sequence, and receipt field name `manualReviewRequired`.
- **`src-tauri/src/family.rs`** (modified `2026-12-22`–`2026-12-28`): 16-family bijection (`FAMILIES`), including `larp_neo`, `vibox`, `legend`, `sixmoon`, `kelvaroq`, and `ocean-drive`.

The `JAXE_*` and `VESPER_*` environment overrides, and the receipt field names `virageDxgiFrames` and `virage_dxgi_frames`, were removed on `2026-12-29`.

Notable Meridian modifications to the adapted material include:

- `classify_crash` returns a structured crash record and ignores advisor lines
- noise tokens are stored without the workbench trailing `_`
- later `audit.rs` work, including the key/value receipt parser and the PR #31 gate and receipt changes

## Meridian's own code

These parts are Meridian's own work, not `activity-workbench` material:

- the native Rust flight runner (`meridian-runner` `0.2.2`; `0.1.0+meridian.1` was the retired v0.3 VIrage port)
- the native `egui` frontend (`crates/meridian-egui`)
- the opt-in shadow auditor (`src-tauri/src/clean_room/`, rewritten on `2026-12-30` with independent generic rules)
- `KvReceipt` parsing
- Gate Rubric v3
- the `vr-openxr-v1` prototype

`runner/CREDITS.md` records the separate credits for `meridian-runner`, and `runner/SOURCES.md` records the provenance of its offsets and methods.

## Bundled third-party assets and fonts

- **Inter** — Copyright (c) 2016 The Inter Project Authors (<https://github.com/rsms/inter>), licensed under the **SIL Open Font License, Version 1.1** (`OFL-Inter.txt`). Embedded in `crates/meridian-egui/src/theme.rs`.
- **JetBrains Mono** — Copyright 2020 The JetBrains Mono Project Authors (<https://github.com/JetBrains/JetBrainsMono>), licensed under the **SIL Open Font License, Version 1.1** (`OFL-JetBrainsMono.txt`). Embedded in `crates/meridian-egui/src/theme.rs`.
- **Intel PresentMon** (`PresentMon.exe` 2.6.1) — Copyright Intel Corporation, licensed under the **MIT License** (`PresentMon-LICENSE.txt`).
- **Activity Kit** (`assets/activity-kit`) — Derived from the actiVIty program's Kit 4 scripts and save files, with Meridian modifications.
