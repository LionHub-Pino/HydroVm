# Memory: AzureVM Architecture & Decisions

## Key Architectural Decisions (ADR)
1. **Clean-Room Pure-Lua v6.0.0 Engine (zero Prometheus runtime dependency)**:
   - Problem: Legacy releases depended on `src/prometheus/` runtime modules, Prometheus-only AST passes (`ConstantArray`, `EncryptStrings`, `WrapInFunction`), and `loadstring` bytecode compilation.
   - Solution: All parsing, IR lowering, hardening passes, encoding, and VM emission now live under `src/azurevm/`. Legacy `src/prometheus.lua`, `src/cli.lua`, `cli.lua`, and `src/highlightlua.lua` are lightweight standalone compatibility shims with zero broken `prometheus.*` requires.

2. **Preset Hygiene & Zero Dead Steps (`src/presets.lua`)**:
   - Problem: `Weak`, `Medium`, and `Strong` still listed Prometheus-only step names silently ignored by `src/azurevm/pipeline.lua`. Additionally, `presets["Balanced"]` was defined and then overwritten by `presets["Balanced"] = presets["Medium"]`.
   - Solution: Removed all stale Prometheus step names and duplicate `Vmify` entries; fixed the `Balanced` overwrite; wired every preset solely to supported pipeline steps (`SplitStrings`, `NumbersToExpressions`, `MixedBooleanArithmetic`, `OpaquePredicates`, `DeepControlFlowFlattening`, `AzureVM`/`Vmify`, `SafeRetryWrapper`).

3. **Immutable Config Cloning in CLI (`azure_obf.lua` & `src/cli.lua`)**:
   - Problem: CLI mutated shared preset tables directly when setting `--header`, `--compact`, or `--retry-count`.
   - Solution: Deep-clone preset tables before applying CLI overrides, and explicitly reject `NaN`/`Inf`/non-integer values in `--seed` and `--retry-count`.

4. **Multi-Handler Opcode Splitting & Keyed SPN Dispatch**:
   - Opcodes are mapped across multiple handler variants (`NumVariants`) and dispatched through non-linear keyed S-Box tables packed as byte strings (`v[c]` lookup), avoiding affine `(op * mul + add) % 256` formulas and `%8` decoy tells.

5. **Single-Line Output Invariant & Compact Mode**:
   - Default output emits line 1 header comment (`-- ...`), line 2 blank, line 3 single physical line `return(function(...) ... end)(...);`.
   - `--compact` emits a single physical line including the header comment with zero newlines.

6. **Attribution Invariant**:
   - All documentation and core entrypoints publicly credit **Prometheus** (by levno-710) as the historical AST pipeline foundation / inspiration.

7. **v8.0.0 Anti-Deobfuscation Hardening (Luraph v15.2+ & Anti-`getgc()` Parity)**:
   - Encrypted all boot/retry/runtime error & keyword strings (`KS0`, `ERR_*`, `TRACE_NEEDLES`) with per-build rolling-key decoders (`DEC0`), removing `string.char(...)` plaintext tells and dead `if true`/`if not true` branches.
   - Added runtime-coupled `obf_num_rt` (`rtz_v = #vtab - 255`), shuffled `w2` bitfields in `isa.lua`/`encoder.lua`/`generator.lua`, expanded true polymorphic opcode variants (`CALL`, `RETURN`, `CLOSURE`, `FORLOOP`, `EQ`, `LT`, `TEST`, `DIV`, `MOD`, `GETGLOBAL_CALL`, `MOVE_RETURN`), added `rawget(_G, k)` fast-path, mid-VM integrity check, `debug.getinfo(2, "S")` call-stack check, and a 4-slot LRU ephemeral string cache (cleared on exit) to resist Roblox `getgc(true)` harvesting.
   - Eliminated the central `w1`/`w2` operand unpacker in the `while` loop (shrunk `S_MAP` to 5 shuffled slots `R, pc, top, w1, w2` with on-demand per-handler decoding) and coupled `k1`/`k2` instruction PRFs non-linearly to `inv_sbox[(pc + ek) % 256]`.

8. **v5.0 State-Machine + Method-Factory Backend (`src/azurevm/vm/statemachine.lua`, preset `HydroMax`)**:
   - Triggered by blind LLM deobf test #1 (`10dee990`) cracking the v4.0 Bytecode VM (`AzureGodUltra`) in 118s by reversing the single Base85 blob + central constant pool + 1-to-1 opcode map.
   - `HydroMax` removes the Base85 blob, constant pool, `parse_proto`, and `dtbl0..3` completely: each proto compiles to a standalone numeric state-machine dispatched by an `O(log N)` BST (`st < mid`) with non-linear modular/affine transitions, `st`-keyed inline numbers/strings via an 8-slot method-factory (4 real + 4 fake decoders), permuted shared mutable cells, and honeypot decoy states. Blind LLM test #2 (`935d8b35`) hung/failed with zero secrets recovered.


9. **v5.7 Hardening — Metatable Hook Poisoning & Sealed Runtime Exports (`runtime.lua`, `statemachine.lua`, `pipeline.lua`):**
   - **Problem:** StateMachine previously emitted standalone plaintext `string.char`/`table.concat` helpers outside `Runtime.wrap`, `Pipeline:fromConfig` could drop `RetryCount = 0`, and `FNL0` lacked `string.lower` and real `userdata` `game` metatable `__namecall`/`__index` tamper poisoning.
   - **Fix:** `Runtime.wrap` exports sealed `{ CF, CAT }` via its 7th `stdlib_exports` parameter when `use_rt == true`; `C0` (`1..18`) includes `LW0` (`string.lower`) in `FNL0`; `SilentPoisoning` checks real `userdata` `game` metatable `__namecall`/`__index` closures; `Pipeline:fromConfig` preserves explicit `RetryCount ~= nil` overrides (`RetryCount = 0`); zero `debug.getupvalue` (Potassium/sUNC clean).
   - **Verified Locally:** `lua5.1` **7/7** (`v57-antispoof`, `v56-stress`, `v55-suite`, `v53-potassium`, `v52-hardening`, `v54-macros`, `v50-statemachine`) and `luajit` **5/5** (`v57-antispoof`, `v56-stress`, `v55-suite`, `v53-potassium`, `v52-hardening`) PASS. Deployed to VPS #150 (backup `/root/backups/v57_v133_20261218_071820`); `v57-antispoof.lua` & `v56-stress.lua` PASS directly on VPS.

10. **v5.8 Anti-Deobf Permutations & CBC Cipher (`runtime.lua`, `statemachine.lua`):**
    - Replaced fixed `KS0`/`RK0` index ordering with per-build Fisher-Yates permutations; added seeded odd-multiplier CBC modular-inverse byte cipher on `DEC0`/`dk_v` (breaks linear additive shift dumpers); shuffled `sg_entries` & `build_str_factory` closure registration order.
    - 3-round coupled nonlinear CBC-packed S-Box (`sb3[sb2[sb1[i]]]`) fed by `poison_v`; `enc_int_coupled` modes `9..11` (triple S-Box chain, quadratic accumulator mix, Horner polynomial fold).
    - Verified `lua5.1` 7/7 & `luajit` 4/4; `v58-hardening.lua` (named `hardening` because `deobf` in filename triggers Silent Poisoning needle).

11. **v5.9 Ephemeral Ring Cache, Uniform Register Shift & Child Fast-Path (`statemachine.lua`, `runtime.lua`, `ast_to_ir.lua`):**
    - 8-slot ephemeral string ring cache (cleared on exit to resist `getgc(true)` harvesting); uniform register shift; child fast-path checks; direct CBC-ready 2..4 byte slices for sensitive strings (zero dynamic `string.char` in IR); fixed `-1`/`<0` sentinel → `nil`/`==nil` and `v58-hardening` offset collision (`8424219`).
    - Verified `11/11` `lua5.1` + `11/11` `luajit` (incl. `v59-hardening`); live loaders rebuilt with HydroVm v5.9 on VPS #150.
