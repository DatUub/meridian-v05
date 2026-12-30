# Credits

`meridian-runner` is licensed under `GPL-3.0-only` (see `LICENSE`). It builds on the work of others:

| Who | What we use | License |
|---|---|---|
| QFV and VIctory | the method of the script hook, the camera, the clock and the weather, and all offsets in the title | GPL-3.0-or-later |
| steenax | script hook and command table, through QFV | GPL-3.0 |
| sandbar | engine clock, through QFV | GPL-3.0 |
| ScriptHook VI NativeDB | the names, numbers and types of the title's functions | CC BY 4.0 |
| ScriptHookVI (nanoeray and contributors) | the native handler scanner method (`src/scan.h`) and scene-control call patterns (`no_wanted`, `traffic`, `probe_ground`, `map_ground`) | MIT |
| ERROR890 and BZRK | the camera paths in `routes/` for Meridian's Activity Kit; Meridian moved the six of `meridian-city` | GPL-3.0-only |
| BZRK | the heavy track `meridian-heavy` with `sky-run` and `blast-plaza`, and the places and the rhythm of explosions that they come from | GPL-3.0-only |
| VIper (viper-community) | the number of the explosion command and what its cells are | LGPL-2.1-or-later |
| PresentMon | `tools\PresentMon.exe` 2.6.1, unchanged; it measures the frames | MIT, see `tools\PresentMon-LICENSE.txt` |
| The Rust crates `blake3`, `serde`, `serde_json`, `sha2`, `windows-sys` | hashes, JSON, Windows functions | Apache-2.0, all of them also under other licenses (MIT, or CC0-1.0 for `blake3`) |

`SOURCES.md` says exactly what comes from where.

## Legacy result compatibility

Meridian v0.2 and v0.3 used a flight program derived from [VIrage](https://github.com/VIrage-bench/VIrage) by The VIrage Team (`GPL-3.0-or-later`), through Meridian's vIrager fork of VIrage 0.7.3 and its later Rust port. We credit The VIrage Team and vIrager contributors for that work.

The initial `meridian-city` track structure (commit `59a5724`) was also modeled on `virage-reference` from VIrage (the same six zone kinds, ordering, 60/60/60/51/46/172 s durations, and day/night transitions), with different camera paths that have since been moved.

Meridian v0.4.0 replaced the VIrage-derived runtime, DLL, and reference tracks with `meridian-runner`. The desktop app retains compatibility code only for opening and checking saved v0.2/v0.3 results, and those results are never compared with new flights. The [original v0.3.1 flight credits](https://github.com/ERROR890/meridian/blob/3544d4cc3728e16ea7af789c77dd5fbaddcc8f05/flight/CREDITS.md) preserve the complete historical attribution.
