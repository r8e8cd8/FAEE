# Third-party notices

This file records third-party components used by FAEE. FAEE itself is licensed under the MIT License; third-party components keep their own licenses.

## unidbg

- Project: https://github.com/zhkl0228/unidbg
- Artifact: `com.github.zhkl0228:unidbg-android:0.9.9`
- License: Apache License 2.0
- Usage in FAEE: `faee-unidbg` declares it as a Maven dependency and calls its public API (`com.github.unidbg.*`) to provide the Android/arm64 emulation backend and syscall/memory hooks.
- Source handling: FAEE does not copy, modify, or redistribute unidbg source code. No unidbg `.java` files or packaged jars are present in this repository. The dependency is resolved by Maven at build time.
- License text: https://www.apache.org/licenses/LICENSE-2.0

FAEE is an independent project and is not affiliated with or endorsed by the unidbg project. The package name `com.faee.unidbg` and API references describe the dependency only.

## Dart SDK / Flutter Engine reference sources

- Location: `host/ref/`
- Sources: selected `.cc` / `.h` / `.dart` files from the Dart SDK and Flutter Engine (mainly Dart 3.11.5).
- License: BSD-style, as stated in each file's original copyright header (`Copyright (c) 2012, the Dart project authors`).
- Usage: kept as evidence for offsets and struct layouts cited in experiment reports; `dart_api_3.11.5.h` is a build input for `host/faee_host/build.sh`.
- See `host/ref/README.md` for details.

## Other dependencies

`pom.xml` also declares `slf4j-api`, `slf4j-simple` and `junit` under their respective standard open-source licenses. `flutter-aot-inspector/requirements.txt` declares no third-party Python dependencies for core features.
