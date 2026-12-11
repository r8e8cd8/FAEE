![FAEE — Flutter AOT offline execution & debugging](flutter-aot-inspector/docs/assets/logo.svg)

> **Language / 语言**: English | [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-arm64--v8a-lightgrey)
![Java](https://img.shields.io/badge/Java-17%2B-blue)

# FAEE

A standalone Flutter / Dart AOT execution and debugging framework. Following the unidbg style: load `libflutter.so` + `libapp.so` in Unicorn, initialize the Dart VM, call AOT functions by name with arguments, and set breakpoints / inspect registers and memory like debugging a native SO. **No app launch, no device, no dump or recorded snapshot required.**

## What you can do

- **Offline VM startup**: input is only `vm.json` + the two SOs; pure Unicorn execution, no device dependency
- **Call functions by name with arguments**: `identityHashCode 3 → 34803`, `7 → 81207`; arguments pass through and results are checkable against a real device
- **Breakpoints / stepping / registers / memory**: bring a Dart AOT function and its state to the debugger
- **Version coverage**: VM startup verified on Dart 3.5–3.14; the 72GB heap of 3.12 and the v11 layout + merged snapshots of 3.13 are handled

## Quick start

```bash
cd faee-unidbg
mvn -q clean compile
mvn -q compile exec:java \
  -Dexec.mainClass=com.faee.unidbg.FaeeDemo \
  -Dexec.args="<vm.json> <libflutter.so> <libapp.so> identityHashCode 3"
```

`INVOKE-PASS` is the only success signal; failures print the error and exit non-zero. Without a library prefix `dart:core` is assumed; use `library::function` otherwise, e.g. `dart:math::max 3 7`. The path is chosen by params version: v11+ uses top-level `Dart_Invoke` with arguments, ≤v10 uses the heap Closure.

`vm.json` and the two SOs are generated from an APK by the upstream tool (static, no device):

```bash
python scripts/one_click.py <app.apk> --profile-id <id> --app-name <name> --app-version <ver>
```

## Write your own Java class

Mirrors unidbg's `new AndroidEmulatorBuilder()` → `loadLibrary()` → `findSymbol()` → `call`:

```java
VmOffsets off = VmOffsets.load(Paths.get("myapp.vm.json"));
try (FaeeEmulator faee = new FaeeEmulator("com.my.app", true)) {
    DartVmRuntime rt = new DartVmRuntime(faee, off,
            Paths.get("libflutter.so"), Paths.get("libapp.so"), true, false);
    rt.verifyBinaries();
    rt.loadLibraries();
    if (!rt.verifyInitFingerprint()) throw new IllegalStateException("SO/profile mismatch");
    rt.patchFlags();
    if (!rt.callDartInitialize(2_000_000).passed) throw new IllegalStateException("gate A failed");

    DartVmRuntime.InvokeResult r = rt.invokeTopLevelWithArgs("dart:core", "identityHashCode", 3);
    System.out.println(r);  // 34803
}
```

Standard Maven layout, no `pom.xml` change needed. Put throwaway experiments in `faee-unidbg/src/test/java/com/faee/unidbg/test/` (run `mvn -q test -Dtest=ClassName`), reusable classes in `faee-unidbg/src/main/java/com/faee/unidbg/` (next to `FaeeDemo.java`). Ready-made templates: `U11ArgInvokeTest.java`, `FaeeDemo.java`.

Two invocation APIs:

| API | Use | Requires |
|---|---|---|
| `invokeClosureWithArgs(nameSubstr, args...)` | find a heap Closure by name substring, call with arguments | function kept as a Closure, not tree-shaken (≤3.12) |
| `invokeTopLevelWithArgs(libraryUrl, name, args...)` | official `Dart_Invoke` top-level call with arguments (recommended for 3.13+) | top-level function not tree-shaken; Number/String arguments |

For debugging use `new FaeeDebugger(backend, breakpointManager, annotator)`, supporting `run` / `resume` / `stepInto` / `stepOver` / `runUntil`; on a breakpoint hit use `formatRegisters()` and `MemoryViewer.hexdump()`. Full example: [`faee-unidbg/DEMO.md`](faee-unidbg/DEMO.md).

## Limits

1. **Functions are limited by the snapshot**: tree-shaken functions have no Closure and the call fails honestly.
2. **Debugging needs entry addresses**: entry/inner vaddrs come from static analysis or a device snapshot; a function name alone is not enough.
3. **Return values are not fully objectified**: `raw=[null]` means the raw object slot is not restored; `toString` and argument sensitivity are available.
4. **New version means new profile**: Dart version changes shift symbol offsets, struct layouts and heap layout; re-run `profile-build` (automatic, no device).
5. **No JIT / complex state**: long functions containing JIT code and complex object state still need adaptation or device capture.

## Repository layout

- `faee-unidbg/` — main implementation: offline execution and debugging Maven project, see [`DEMO.md`](faee-unidbg/DEMO.md)
- `scripts/one_click.py` — APK → profile → vm.json preparation
- `flutter-aot-inspector/` — separate track: real-device adb CLI for object discovery and semantic validation, see [its README](flutter-aot-inspector/README.md)
- `docs/` — verification and boundary documents

The article "一次 unidbg 的 Dart 运行研究记录" corresponds to `faee-unidbg/`.

## License and acknowledgements

FAEE is released under the [MIT License](LICENSE).

`faee-unidbg` depends on [unidbg](https://github.com/zhkl0228/unidbg) `0.9.9` via Maven and calls its public API; no unidbg source is copied or modified in this repository. unidbg is licensed under the **Apache License 2.0**; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

FAEE is an independent project and is not affiliated with or endorsed by the unidbg project. The package name `com.faee.unidbg` and API references are descriptive of that dependency, not a claim of official status.
