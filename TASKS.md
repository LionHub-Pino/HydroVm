# Tasks: AzureVM Roadmap

## Completed (HydroVm v6.0 — Tier A/B/C: Engine Upgrade, Hardening Audit & Web Integration)
- **Tier A — Engine hardening:**
  - `src/azurevm/vm/statemachine.lua`: per-proto CBC string factory (`proto_mf_v`), closure dispatch (`use_closure_dispatch`, `dsp_v[sid]`), fixed dead `enc_int_coupled` mode 8 (12 real modes).
  - `src/azurevm/vm/retry_wrapper.lua`: fixed `string.format` arg/slot misalignment (33 placeholders ↔ 34 args) that emitted invalid Lua (`local local`, shifted env fetch, doubled tail); env fetch now `local _tp,_err,_sel=env[type],env[error],env[select]`; wrapper verified syntax + runtime (`HELLO_FROM_VM`).
  - `azure_obf.lua`: `VERSION = "v6.0"`, `--neutral-header` flag; headers `HydroVm v6.0 [Protected]`; `v57/v58/v59` tests accept v6.0 header.
- **Tier B — Anti-deobf & e2e hardening:**
  - `src/azurevm/vm/runtime.lua`, `src/azurevm/vm/retry_wrapper.lua`: env-fetch diversified per build (eliminates duplicate `>=24`-byte literals flagged by R2.2); parser/frontend/IR pass fixes aligned with the hardening matrix.
  - Verified `lua5.1`: `tests/e2e/hardening_eval.lua` **24/24 PASS**; regression **9/9 PASS** (`v59-hardening`, `v58-hardening`, `v57-antispoof`, `v56-stress`, `v55-suite`, `v54-macros`, `v53-potassium`, `v52-hardening`, `v50-statemachine`).
  - Verified `luajit`: regression **9/9 PASS** (same suites).
  - CLI smoke (`Azure15_2`, `AzureGodUltra`, `HydroMax`, `HydroMaxUltra` at seeds 777 / 12345 / 59101): compile + `loadstring` + execute OK, `luac5.1 -p` OK; `--neutral-header` hides `HydroVm` in output; `--version` reports `HydroVm v6.0`.
- **Tier C — Docs & Web integration:**
  - Docs synced to v6.0 (`README.md`, `PROJECT.md`, `TASKS.md`, `MEMORY.md`, `CHANGELOG.md`, `src/presets.lua`).
  - `azurevm_web` labels/engine metadata updated to `HydroVm v6.0` (Cloud v15.0 unchanged).

## Completed (HydroVm v5.9 — Ephemeral Ring Cache, Uniform Register Shift & Child Fast-Path)
- [x] `src/azurevm/vm/statemachine.lua`: 8-slot ephemeral string ring cache; uniform register shift; child fast-path checks; 3-round CBC S-Box; shuffled `KS0`/`RK0`; fixed offset collision `8424219` in `v58-hardening.lua`.
- [x] `src/azurevm/vm/runtime.lua`: fixed `-1`/`<0` sentinel → `nil`/`==nil`; CBC odd-multiplier byte cipher; zero `debug.getupvalue`.
- [x] `src/azurevm/compiler/ast_to_ir.lua`: direct CBC-ready 2..4 byte slices for sensitive strings.
- [x] Verified `lua5.1` 11/11 + `luajit` 11/11 (incl. `v59-hardening`); deployed live loaders with HydroVm v5.9.
- [x] Docs synced to v5.9: `CHANGELOG.md` (added v5.8 + v5.9), `README.md`, `PROJECT.md`, `src/config.lua`, `MEMORY.md`.

## Completed (HydroVm v5.8 — Anti-Deobf Permutations & CBC Cipher)
- [x] `runtime.lua`: per-build Fisher-Yates `KS0[1..59]` & `RK0[1..22]`; seeded odd-multiplier CBC cipher on `DEC0`/`dk_v`; shuffled closure registration order.
- [x] `statemachine.lua`: 3-round coupled CBC S-Box (`sb3[sb2[sb1[i]]]`); `enc_int_coupled` modes `9..11`.
- [x] `tests/regression/v58-hardening.lua`: red-team deobfuscation resistance audit.

## Completed (HydroVm v5.7 — Anti-Spoof, Metatable Integrity & Sealed Runtime)
- [x] `src/azurevm/vm/runtime.lua`: Expanded `RAW_RBX` (`userdata`, `game`, `__namecall`, `__index`), added `LW0` (`string.lower`) into `FNL0`/`C0` (`1..18`), added real `userdata` `game` metatable `__namecall`/`__index` `string.dump`/`islclosure`/`iscclosure` hook detection (`SilentPoisoning`), and exported sealed `CF`/`CAT` via 7th `stdlib_exports` arg in `Runtime.wrap`.
- [x] `src/azurevm/vm/statemachine.lua`: Bumped to `HydroVm v5.7`; reused sealed `{ CF = cf_v, CAT = tc_v }` from `Runtime.wrap` when `use_rt == true`, eliminating extra plaintext `string.char`/`table.concat` tells.
- [x] `src/azurevm/pipeline.lua`: Preserved explicit `self.config.RetryCount` overrides (`RetryCount = 0`) in `Pipeline:fromConfig`.
- [x] Bumped headers (`generator.lua`, `azure_obf.lua`) and verified regression suites on both `lua5.1` (7/7: `v57-antispoof`, `v56-stress`, `v55-suite`, `v53-potassium`, `v52-hardening`, `v54-macros`, `v50-statemachine`) and `luajit` (5/5: `v57-antispoof`, `v56-stress`, `v55-suite`, `v53-potassium`, `v52-hardening`).
- [x] Synced AzureVM v5.7 (`azure_obf.lua`, `src/`, `tests/regression/v56-stress.lua`, `v57-antispoof.lua`) to VPS #150 (backup `/root/backups/v57_v133_20261218_071820`); `lua5.1` `v57-antispoof.lua` & `v56-stress.lua` PASS directly on VPS.

## Completed (v6.0.0 — Pure-Lua Clean-Room Engine)
- [x] Primary CLI modernized in `azure_obf.lua` (version `v6.0.0`, preset cloning, strict `--seed`/`--retry-count` validation, `--header`, `--compact`, `-o/--out`, `-v/--version`, `-h/--help`).
- [x] Preset cleanup in `src/presets.lua`: removed dead Prometheus-only step names (`ConstantArray`, `EncryptStrings`, `WrapInFunction`), removed duplicate `Vmify`, fixed `Balanced` overwrite bug, wired all 17 core presets + aliases to real `src/azurevm/pipeline.lua` steps.
- [x] Legacy shim cleanup: updated `src/config.lua`, `src/prometheus.lua`, `src/highlightlua.lua`, `src/cli.lua`, and `cli.lua` to remove broken `prometheus.*` requires and the dead upstream installer URL while preserving backward compatibility.
- [x] Documentation updated (`README.md`, `PROJECT.md`, `MEMORY.md`, `TASKS.md`, `CHANGELOG.md`) for AzureVM v6.0.0 with explicit Prometheus attribution.

## Completed (v3.1.0 / v3.0.0 Historical Milestones)
- [x] Indistinguishable decoy handlers (no `%8` tells), keyed S-Box SPN dispatch, constant decomposition, polynomial opaque predicates, Roblox API honeypots with silent poisoning.
- [x] Multi-handler opcode splitting, frame salting, sealed register bank, Pure VM presets (`Luraph15_Ultra`, `PureVM`, `pure`).

## Backlog
- [ ] Update legacy `tests/regression/*` scripts that still reference `prometheus.*` module paths to use `azurevm.*`.
- [ ] Expanded JIT trace-abort suppression benchmarks on low-end Android Roblox executors.
- [ ] Optional multi-pass variable name permutation dictionary expansions.
