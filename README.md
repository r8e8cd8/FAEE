<!-- Repository-root display copy. Keep in sync with flutter-aot-inspector/README.md; only relative paths differ. -->
![FAEE — flutter-aot-inspector](flutter-aot-inspector/docs/assets/logo.svg)

> **Language / 语言**: English | [简体中文](https://github.com/r8e8cd8/FAEE/blob/main/README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-41%2F41-brightgreen)
![Platform](https://img.shields.io/badge/platform-arm64--v8a-lightgrey)
![Version](https://img.shields.io/badge/version-v1.2.0-blue)

# flutter-aot-inspector

> **Looking for the unidbg offline execution/debug framework?** See [`faee-unidbg/`](faee-unidbg/) — load two SOs in Unicorn, initialize Dart VM, invoke AOT functions by name with arguments, set breakpoints, no device required. Usage in [`faee-unidbg/DEMO.md`](faee-unidbg/DEMO.md). This README describes the other track: the real-device adb CLI for object discovery and semantic validation.

On a real Android device, perform **object discovery, signature analysis, and business-semantic validation** on Flutter / Dart AOT apps — no app modification, no fabricated results, and every conclusion traceable to experimental evidence.

## What you can do

- **Execute real Closures** — run the target app's own Dart functions in the AOT environment, not simulated or rewritten (E9.3 / E11).
- **Discover objects in the AOT heap** — scan Library / Closure / Function, resolve parameter signatures and entry points (E9 / E10; second app BilldDesk: 172 objects + 172 signatures fully resolved).
- **Validate business semantics** — call the app's own parser to obtain return objects, compare field by field against source-derived expectations (E12 / E13).
- **One-command deploy from any APK** — `profile-build` auto-profiling → `deploy` compile and push → on-device e3 smoke test; works on a fresh machine (E17).

![FAEE workflow — from APK to verified business semantics](flutter-aot-inspector/docs/assets/workflow.svg)

## 30-second quick start

```bash
cd flutter-aot-inspector
python faee_cli.py test        # offline self-check 41/41, verify environment first
python faee_cli.py deploy --apk <app.apk> --profile-id <id> \
  --app-name <name> --app-version <ver>
```

A real analysis command (all 7 stages ok, `passed: true`):

```text
$ python faee_cli.py run _parseEntry "s:feat: add dark mode" --irrexpreg --validate
[INFO] profile loaded id=localsend-arm64 offsets=11
[INFO] environment matches profile id=localsend-arm64
[INFO] candidate scan done count=1 name_filter=_parseEntry
[INFO] signature analysis done fn=_parseEntry value=1 named=0 reachable=ok
passed: True
environment ok · discover ok · signature ok · capability ok · execute ok · decode ok · validate ok
```

**Offline sandbox replay** (device dump → independent decode → Unicorn re-run of real machine code, one command):

```text
$ python faee_cli.py sandbox --profile billd-arm64     --from-dump tests/fixtures/sandbox/e21_dump.log --libapp <libapp.so>
passed: True · deploy ok · dump ok · decode ok · replay ok
```

> **First time?** Read [`docs/QUICKSTART.md`](flutter-aot-inspector/docs/QUICKSTART.md) — environment setup, NDK detection, and the full steps to analyze your own app. Core features have zero third-party Python dependencies; the optional sandbox replay stage uses `unicorn`.

**Current version v1.2.0** · See [Limitations](#limitations) below and [`CHANGELOG.md`](flutter-aot-inspector/CHANGELOG.md) for the support matrix and known limitations.

---

## Positioning and principles

A standalone Flutter/Dart AOT execution and runtime analysis framework (production engineering implementation).

This project packages the capabilities verified by experiments E1–E13 in the `FAEE_P0` repository into reusable, configurable, regression-tested modules. **Experimental code is the evidence baseline; this project is the engineering implementation — the two are separate and never overwrite each other.**

### Three capability tiers (verified separately, must not be merged)

| Tier | Conclusion | First achieved |
|---|---|---|
| ① Make the Dart VM execute a real Closure | Passed | E9.3 / E11 |
| ② Make LocalSend's own parser run in AOT and produce objects | Passed | E12 |
| ③ Understand the return value and independently verify its business semantics | Passed | E13 |

**Not yet verified**: P1 named arguments, P2 getter receiver. Cross-app generality was verified in E15 (object discovery + signature analysis), but the second app's full invocation capability is unverified. Do not claim completion early.

### Five non-negotiable principles

1. **No fabrication**: never construct fake Closure / Function / receiver / signature / kind_tag / entry points.
2. **No tampering**: never modify objects, signatures, or metadata in the AOT snapshot, and never restore pruned dictionary entries.
3. **No baseline changes**: `host/faee_host/faee_host.c` is the evidence baseline — not a single line changed; existing stage behavior is unchanged.
4. **Configured environment**: binary-specific constants such as BSS offsets, cids, and flags live in `profiles/`, never scattered in code.
5. **Wrap before migrating**: thin wrappers + passing regression first, then gradually migrate capabilities into modules; no big-bang rewrite.

---

## Quick start

```bash
cd flutter-aot-inspector

# Unified test entry: offline self-check 23 items (no device needed)
python faee_cli.py test
# Including 9 end-to-end cases (device online) -> 32 total
python faee_cli.py test --e2e

# View capability registry / environment profiles
python faee_cli.py capabilities
python faee_cli.py profiles localsend-arm64

# Compare measured environment against profile (with binary fingerprint check)
python faee_cli.py verify

# With device online: four baseline regressions / execution pipeline
python faee_cli.py regress
python faee_cli.py run _parseEntry "s:feat: add dark mode" --irrexpreg --validate

# One-command deploy: APK -> auto profile -> host variant -> compile -> push -> e3 smoke
python faee_cli.py deploy \
  --apk <app.apk> --profile-id <id> --app-name <name> --app-version <ver>
# With an existing profile, skip auto-profiling: add --profile profiles/<id>.json
```

Every CLI result carries `evidence` (experiment ID + commit), traceable to `实验记录.md` and `host/*_raw.log`.
Failures emit structured diagnostics (`reason` + `hint`) — evidence is never invented.

**Git Bash path note**: `deploy` reads the device directory from the profile's `host_lib_dir` by default, with no environment variables needed.
If you pass `--remote-dir /data/...` manually, prefix the command with `MSYS_NO_PATHCONV=1`, otherwise MSYS will mangle the path.

---

## Validation results

### P0 skeleton live run (2026-12-02)

| Check | Result |
|---|---|
| Offline self-check `tests/test_smoke.py` | **23/23 passed** (via `faee_cli.py test`) |
| Environment `verify` | Android 36 / arm64-v8a / Seeker matches profile; `libflutter.so` and `libapp.so` SHA-256 both match |
| Four baseline regressions `regress` | E6-PASS / E8.1-PASS / E9.1 `81207` / E11 `EN_US` all passed |
| Nine end-to-end cases `e2e_validate.py` | **9/9 passed** (feat/fix/security/unknown-prefix/breaking/scopes/perf/i18n/docs), field-by-field match with source expectations |
| Baseline integrity | `host/faee_host/faee_host.c` unchanged; existing stage behavior unchanged |

The engineering layer fixed three **parsing-layer** issues during wrapping (agent untouched):

1. `e10sig` data rows have 9 numeric columns; the regex missed one, crashing the discovery stage.
2. `category`'s index is a **raw int32 value** (0/1/2/3/4); the agent's `SmI=` line only prints on even values and emits `value>>1` (misreading other=4 as 2). Now read from the `+0x08` raw hex in the `slots` line.
3. The `scopes` backing Array has null-capacity slack; it must be truncated to `GrowableObjectArray.length`.

All three were added to the offline self-check to prevent regressions. See `e2e_validation_report.json` for the detailed report.

---

## Core systems

### 1. Runtime Profile (environment profile)

One profile per app / binary combination, turning "binary-specific hardcoding" into an "environment capability description".

- Location: `profiles/*.json`, schema at `config/schema/runtime_profile.schema.json`
- Contents: target (Android/ABI/device), runtime (Engine/VM/AOT), **offsets** (flag/cid, explicitly marked "applies only to this binary"), capabilities, evidence
- Current profiles: `localsend-arm64.json` (LocalSend / Dart VM 3.11.5, arm64-v8a), `billd-arm64.json` (BilldDesk / Dart VM 3.10.8, arm64-v8a)

### 2. Capability Registry

Records not just "whether callable" but **why**, from which experiment, and where the evidence is.

- Location: `config/capability_registry.json`
- Each capability: `status` (verified / limited / unsupported / untested), `evidence` (experiment ID + commit), `reason`, `constraint`
- CLI: `python faee_cli.py capabilities`

### 3. Execution Pipeline

Turns the manual workflow into stages. The **7 stages** defined in E14 each have **independent input, output, error state, and evidence record**:

```
┌─────────────────────────────────────────────────────────────────┐
│ 01 Environment Detection   in: profile id + device serial       │
│    identify device/ABI/VM/Engine/AOT  out: verified env + fp    │
│                                        err: offline / fp mismatch│
├─────────────────────────────────────────────────────────────────┤
│ 02 Runtime Discovery       in: verified env + name substring    │
│    discover Library/Closure/Function out: candidate Closures    │
│                                        err: no candidate        │
├─────────────────────────────────────────────────────────────────┤
│ 03 Signature Analysis      in: candidate Closure                │
│    resolve param count/type/named  out: Signature + VM Found row│
│                                        err: signature parse fail │
├─────────────────────────────────────────────────────────────────┤
│ 04 Capability Check        in: Signature + Registry + Profile   │
│    judge call conditions/limits   out: callable/not + reason    │
│                                        err: not callable        │
├─────────────────────────────────────────────────────────────────┤
│ 05 Execution               in: candidate + args + flag decision │
│    execute real Closure legally  out: return object + agent log │
│                                        err: agent nonzero/abort │
├─────────────────────────────────────────────────────────────────┤
│ 06 Result Decoding         in: return object (legal Handle)     │
│    read-only decode fields       out: {category,scopes,breaking,text}│
│                                        err: undecoded/pruned    │
├─────────────────────────────────────────────────────────────────┤
│ 07 Validation              in: decoded fields + source expected │
│    field-by-field compare        out: passed + diffs + evidence │
│                                        err: semantic mismatch   │
└─────────────────────────────────────────────────────────────────┘
```

**Hard constraint**: any stage failure stops the pipeline; later stages are marked `skipped` (with reason); the final `passed` is true only when **all 7 stages are ok**. A "successful-looking" result after a failure is never allowed.

**Implementation status**: the 7-stage pipeline landed in E14.1 (`c017466`), with `_parseEntry` as the end-to-end example; E14.2/3 (`fe29f57`) added error taxonomy and evidence reports. See `flutter-aot-inspector/docs/E14.1_TASK.md`.

---

## Directory structure

```
flutter-aot-inspector/
├── README.md                 This file (English)
├── README.zh-CN.md           简体中文版
├── CHANGELOG.md              Version changes and known limitations
├── LICENSE                   MIT license
├── faee_cli.py               Unified CLI entry
├── requirements.txt          Dependencies (currently zero third-party)
│
├── common/                   Shared infrastructure
│   ├── logging.py            Structured logging
│   └── result.py             Unified result model (with evidence refs)
│
├── host/                     Host controller: device connection, dispatch, results
│   └── device.py             adb device wrapper
│
├── agent/                    Target process interaction: VM API, memory, legal calls
│   └── bridge.py             faee_host agent binary wrapper (read-only thin wrapper)
│
├── runtime/                  Dart VM / Flutter Engine version and runtime adaptation
│   ├── profile.py            Runtime Profile loading and validation
│   ├── detect.py             Environment detection (profile-backed for now)
│   ├── ndk_tools.py          Android NDK toolchain auto-detection (no hardcoding)
│   ├── profile_builder.py    APK -> profile auto-profiling
│   └── deployer.py           One-command deploy orchestration
│
├── discovery/                Library / Closure / Function / object discovery
│   └── scanner.py            Candidate discovery interface (e10sig / e9closure)
│
├── analysis/                 Signature parsing, object layout, call-condition analysis
│   └── signature.py          Signature parsing (from e10sig output)
│
├── execution/                Argument construction, dispatch, result management
│   └── pipeline.py           Execution Pipeline (stage orchestration)
│
├── validation/               Result validation, regression, evidence records
│   ├── semantic.py           Field-level semantic validation
│   ├── regression.py         Four baseline regressions
│   └── test_runner.py        Unified test entry (offline + optional e2e)
│
├── config/                   Configuration and schemas
│   ├── capability_registry.json        Capability registry (status + evidence + reason)
│   └── schema/
│       ├── runtime_profile.schema.json
│       └── capability_registry.schema.json
│
├── profiles/                 App and environment profiles
│   ├── localsend-arm64.json  LocalSend profile (E13 real data)
│   └── billd-arm64.json      BilldDesk profile (E15 real data)
│
├── experiments/              Experiment baseline index (pointers only, no raw logs)
│   ├── README.md
│   └── baseline_manifest.json
│
├── docs/
│   ├── ARCHITECTURE.md       Architecture design
│   ├── QUICKSTART.md         From-zero guide (newcomer entry)
│   ├── README.zh-CN.md       Chinese version
│   └── assets/
│       ├── logo.svg          Project logo (original)
│       └── workflow.svg      Workflow diagram
│
└── tests/
    └── test_smoke.py         Offline self-check (no device needed)
```

### Module ownership and dependency direction

Layered by responsibility; each layer depends only on the layer below — no reverse references or cross-layer calls:

| Layer | Module | Responsibility | Explicitly not doing |
|---|---|---|---|
| L0 Infrastructure | `common` | Logging, result model | No business semantics |
| L1 Device | `host` | adb connection, command dispatch | No Dart/VM knowledge |
| L2 Process | `agent` | stage→CLI mapping, stdout parsing | No object memory, no VM logic |
| L2 Environment | `runtime` | Profile loading, detection, capability query | No function execution |
| L3 Domain | `discovery` / `analysis` | Candidate discovery, signature and call conditions | No function execution |
| L3 Domain | `validation` | Semantic validation, baseline regression | No object modification |
| L4 Orchestration | `execution` | 7-stage pipeline orchestration | No concrete VM operations |
| L5 Entry | `faee_cli` | Command dispatch | No business logic |

**Dependency direction** (single arrow = call allowed, reverse forbidden):

```
faee_cli (L5)
    ↓
execution (L4)  ──────────────┐
    ↓                          │
discovery / analysis / validation (L3)
    ↓                          │
agent / runtime (L2)  ─────────┘
    ↓
host (L1)
    ↓
common (L0)
```

- `agent` is the **only** module that interacts with the `faee_host` process; upper layers see only Python objects.
- `runtime` provides Profiles and capability queries; `execution`'s flag decisions must go through it — no hardcoded offsets.
- Configuration (`config/`, `profiles/`) and schemas are data, not part of code dependencies; only L2 reads them.

See [`flutter-aot-inspector/docs/ARCHITECTURE.md`](flutter-aot-inspector/docs/ARCHITECTURE.md).

---

## Roadmap

| Stage | Content | Status |
|---|---|---|
| P0 | Project skeleton, module boundaries, unified interfaces, logging and config | ✅ Done (a00b4bb) |
| E13 | Field-level semantic validation of LocalSend's own business function | ✅ Done (66fd151) |
| E14 | First formal execution workflow (scan→discover→sign→call→verify automation) | ✅ Done (E14.1=c017466 / E14.2+E14.3=fe29f57): 7-stage pipeline + error taxonomy + evidence reports |
| E15 | Second app validation (at least object discovery + signature analysis) | ✅ Done (3c47059): BilldDesk v0.659.0 / Dart 3.10.8, 172 objects + 172 signatures; universal offset auto-location (`flutter-aot-inspector/docs/E15_UNIVERSAL_LOADER.md`) |
| E16 | Full environment support (multi-device/Engine/Dart/ABI/AOT adaptation) | ✅ Done (within bounds): 5-version static matrix 5/5, engine_probe reachability criterion, host_variant tiered degradation, 3.14.0 judged structurally unsupported on-device (missing libapp.so + vm_isolate/null_sentinel refactor, no fabrication). **Bounds**: arm64 single device only; dynamic layer verified on BilldDesk/LocalSend only (`flutter-aot-inspector/docs/E16_VERSION_MATRIX.md`) |
| E17 | Production release (deploy, diagnostics, error handling, automated tests, docs) | ✅ Done: `profile-build` (APK→profile) + `deploy` (profile→variant→compile→push→e3 smoke, 5/5 on device) + `test` (offline 23/23, with e2e 32/32) + structured diagnostics |
| v1.1.0 | `sandbox` command: device dump → offline decode → Unicorn replay of real machine code | ✅ Offline 41/41 (23 smoke + 18 sandbox); 3 recorded device dumps replay PASS; PP getter auto-located with self-check; on-device smoke of the engineered variant pending device access |

### Engineering start ≠ release complete (must be distinguished)

**"Ready to enter formal engineering development" and "all engineering-start gates satisfied" are two different things — do not conflate them:**

| Dimension | Status |
|---|---|
| Formal engineering development started? | ✅ Yes (P0 skeleton complete) |
| All four engineering-start gates satisfied? | ✅ Yes (4/4) |

**Four engineering-start gates** (user-defined):

1. E13 done — ✅ done (66fd151)
2. E14 pipeline formed (one command completes the verified flow) — ✅ done (c017466 + fe29f57)
3. Second app object discovery + signature analysis done — ✅ done (E15: BilldDesk Dart 3.10.8, 172 objects + 172 signatures, 3c47059)
4. Experiment baseline auto-regressable, refactoring breaks no verified capability — ✅ done (four baseline regressions + host variant leaves original file unchanged)

The second app is not required to have full invocation capability (E15 only requires discovery + signature analysis).

**Conclusion**: all four engineering-start gates are met. E16 (static matrix + 3.14.0 boundary judgment) and E17 (deploy/diagnostics/tests/docs) are also done — **v1.0.0** is ready to release.

---

## Limitations

**Release boundaries must be declared with every version; no overclaiming**:

- Platform: only arm64-v8a / single device (Seeker, Android 16) tested; multi-ABI / multi-device unverified.
- Dynamic layer: only LocalSend 3.11.5 and BilldDesk 3.10.8 completed the startup chain; Dart 3.0.6/3.7.2/3.14.0 are static-recognition only.
- 3.14.0: structurally unsupported (missing libapp.so + vm_isolate/null_sentinel refactor), not worked around by fabrication.
- Capability limits: named arguments unsupported, getter receiver untested; second app (LocalSend) supports discovery, real truth capture and **AOT leaf end-to-end truth** (4/4 matrix: `_emptyPatterns`, `_emptySymbols`, `_sl_rule`, `_newEmpty`; object fields byte-identical), but **not** end-to-end truth on JIT/runtime-generated code (E38 boundary). The 4/4 matrix is bound to the original verification device — cross-device / cross-OS-version truth is **not** claimed (a Pixel 6 / Android 13 replay hits a `br x17` PLT→JIT boundary, now auto-labeled `E38_JIT_BOUNDARY`); see `docs/POSITIONING.md` §8–§10 and `docs/U9_ACCEPTANCE.md`.
- Real crypto/hash primitive restoration: `SystemHash.hash2–hash5` in LocalSend were statically located (24/24 differential) and **restored end-to-end 40/40** — Python reference = Unicorn offline execution = on-device AOT, byte-identical, including on Pixel 6. See `docs/CRYPTO_E2E.md`.
- **Closed-source black-box restoration 40/40**: hash primitives in the commercial closed-source BilldDesk (RootLibrary=`Rbi`) — on-device AOT calls are the sole ground truth, Unicorn offline execution matches them value-for-value, with **no source or reference implementation involved**. See `docs/CRYPTO_BLACKBOX.md`.
- See `CHANGELOG.md` and `flutter-aot-inspector/docs/E16_VERSION_MATRIX.md`.

---

## Internal governance

### Effort allocation (user decision, 2026-12-02)

- 30% low-level experiment breakthroughs (continue P1/P2 / second app after E14)
- 50% formal project construction (this skeleton → E14 execution pipeline)
- 20% environment recognition and compatibility design (Profile / Capability abstraction)

### Relationship to the evidence baseline

- Original experiment code: `host/faee_host/faee_host.c` (169KB, accumulated E1–E13, frozen)
- Original logs: `host/*_raw.log`, `host/e13_*.log`
- Experiment record: `实验记录.md`
- This skeleton calls the existing agent binary **by stage** via `agent/bridge.py` — no copying, rewriting, or refactoring of its logic.
- Baseline commits: `c56f341` (E10+E11 stable baseline), `66fd151` (E13 current HEAD).
