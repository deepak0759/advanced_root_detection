# Build a Flutter Mobile Security & RASP Package

Build a **Flutter plugin package** for mobile application security (Android + iOS), publishable to **pub.dev**, that provides comprehensive Runtime Application Self-Protection (RASP) — detecting rooted/jailbroken devices, tampering, hooking frameworks, emulators, debuggers, and untrusted runtime environments — with an additional hardened NDK-level detection layer on Android that goes beyond Java/Kotlin-only RASP solutions.

Implement from public security research only (OWASP MASVS/MASTG, RootBeer under Apache-2.0, published anti-tampering and Frida-detection literature, Android/iOS security documentation). License as MIT or Apache-2.0.

## Required Detection Capabilities

Each threat category must have multiple independent detection methods so bypassing one doesn't defeat the check.

### Android — privileged access (root) detection
- `su` binary across: `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/vendor/bin/su`, `/data/local/xbin/su`, `/data/local/bin/su`, `/system/sd/xbin/su`, `/system/bin/failsafe/su`
- BusyBox presence
- Magisk artifacts: `/sbin/.magisk`, `/data/adb/magisk`, `/cache/.disable_magisk`, `/dev/.magisk.unblock`, mount namespace indicators
- Zygisk / Magisk DenyList indicators
- Test-keys in `Build.TAGS`
- Dangerous props: `ro.debuggable=1`, `ro.secure=0`, `ro.build.type=userdebug/eng`
- `/system` mounted read-write
- Root manager packages: SuperSU, Magisk Manager, KingRoot, KingoRoot, etc.
- Ability to execute `su`

### Android — hooking / runtime manipulation
- Frida: port 27042 listening, `frida-server` process, `frida-agent` / `gum-js-loop` / `gadget` in `/proc/self/maps`, named anonymous mappings matching Frida signatures
- Xposed / EdXposed / LSPosed: `de.robv.android.xposed.XposedBridge` class lookup, XposedInstaller package, `/system/framework/XposedBridge.jar`, LSPosed modules
- Cydia Substrate
- Runtime bytecode manipulation indicators

### Android — analysis environment (emulator)
- `Build.FINGERPRINT` containing `generic`/`goldfish`/`ranchu`/`sdk`/`emulator`
- `Build.MODEL`, `Build.MANUFACTURER`, `Build.PRODUCT`, `Build.HARDWARE` emulator signatures
- QEMU props: `ro.kernel.qemu=1`, `ro.hardware=goldfish/ranchu`
- Telephony (zero IMEI, emulator numbers)
- Low sensor count
- Emulator files: `/dev/socket/qemud`, `/dev/qemu_pipe`, `/system/lib/libc_malloc_debug_qemu.so`

### Android — debugger detection
- `Debug.isDebuggerConnected()`
- `ApplicationInfo.FLAG_DEBUGGABLE`
- `TracerPid` non-zero in `/proc/self/status`
- Native `ptrace` anti-attach

### Android — app integrity & tampering
- APK signing certificate SHA-256 vs expected
- Installer package name against allowlist (Play Store, OEM stores, MDM)
- Package name vs build-time constant (repackaging)
- APK file hash / ZIP entry integrity

### Android — environment signals
- Screen capture / recording / sharing
- Accessibility service abuse
- System VPN active (configurable)
- Developer mode / ADB enabled (informational)

### iOS — jailbreak
- Classic paths: `/Applications/Cydia.app`, `/Library/MobileSubstrate/MobileSubstrate.dylib`, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt`, `/private/var/lib/apt/`
- Modern (Dopamine, palera1n, rootless): `/var/jb/`, jailbreak-specific bundles
- URL schemes: `cydia://`, `sileo://`, `zbra://`, `filza://`, `undecimus://`
- Sandbox escape: `fork()` succeeds outside sandbox
- Writability test on `/private/` paths
- Symbolic link checks on system directories

### iOS — hooking
- Frida: `_dyld_image_count()` / `_dyld_get_image_name()` scan for `FridaGadget`, `frida`, default port
- Cycript, libcycript, cynject
- Substrate, libhooker, Substitute
- `DYLD_INSERT_LIBRARIES` env var

### iOS — debugger
- `sysctl` with `KERN_PROC` + `P_TRACED`
- `ptrace(PT_DENY_ATTACH, 0, 0, 0)` in release

### iOS — app integrity
- Embedded provisioning profile presence/validity
- Bundle ID verification
- `SecCode` / code-signing verification
- Install source (App Store vs TestFlight vs sideload)

### iOS — analysis environment
- Simulator via `TARGET_OS_SIMULATOR`, env vars, hardware model

## Additional NDK / C++ Native Hardening (Android)

Add a native layer in `android/src/main/cpp/` significantly harder to defeat than Java-layer checks:

- Native ptrace anti-debug: `ptrace(PTRACE_TRACEME, 0, 0, 0)` + forked-child check
- Raw syscall `/proc/self/status` parsing via `syscall(SYS_openat, ...)` + `SYS_read` to bypass Java-layer file hooks; check `TracerPid`
- Per-thread tracer check: iterate `/proc/self/task/*/status`
- C++ `/proc/self/maps` scan for `frida`, `gum-js-loop`, `gadget`, `xposed`, `substrate`, `libhoudini`
- Inline-hook / PLT-hook detection: resolve `open`, `read`, `fopen`, `dlopen` via `dlsym`; read first 8 bytes of prologue; compare against expected ARM64 (`stp x29, x30, [sp, #-N]!`) and ARM-Thumb patterns; flag `B`/`BR`/`LDR PC` hook trampolines
- JNIEnv integrity: verify function-table pointers lie within `libart.so` range (from `/proc/self/maps`)
- Syscall-level file I/O (`syscall(SYS_openat)`, `syscall(SYS_read)`) to bypass Java hooks
- Native-side signing cert verification: expected APK cert SHA-256 as XOR-obfuscated bytes in the `.so`
- `.text` segment integrity via `mprotect` — detect writable code pages
- Frida gadget byte-signature scan; detect `frida-agent-*` named anonymous mappings
- Compile-time string obfuscation: `OBFUSCATE("/system/bin/su")` macro → XOR-encrypted (nothing sensitive in `strings libshield.so`)
- Build flags: `-O2 -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2`
- ABIs: `armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64`
- `__attribute__((always_inline))` on critical checks; split logic across compilation units

## Flutter Plugin Structure (federated pattern)

```
flutter_security_shield/
├── lib/
│   ├── flutter_security_shield.dart
│   ├── src/
│   │   ├── threat_report.dart
│   │   ├── threat_category.dart
│   │   ├── security_config.dart
│   │   ├── severity.dart
│   │   ├── platform_interface.dart
│   │   └── method_channel_impl.dart
├── android/
│   ├── src/main/kotlin/.../ShieldPlugin.kt
│   ├── src/main/kotlin/.../detectors/
│   └── src/main/cpp/
│       ├── CMakeLists.txt
│       ├── jni_bridge.cpp
│       ├── anti_debug.cpp
│       ├── hook_detector.cpp
│       ├── integrity_check.cpp
│       ├── proc_scanner.cpp
│       └── obfuscated_strings.h
├── ios/
│   ├── Classes/
│   │   ├── ShieldPlugin.swift
│   │   └── Detectors/
│   └── flutter_security_shield.podspec
├── example/
├── test/
├── doc/
├── pubspec.yaml
├── README.md
├── CHANGELOG.md
├── LICENSE
├── analysis_options.yaml
└── .pubignore
```

Use `plugin_platform_interface` with abstract `FlutterSecurityShieldPlatform` and default `MethodChannelFlutterSecurityShield`.

## Dart Public API

```dart
final shield = FlutterSecurityShield();

final ThreatReport report = await shield.performCheck(
  SecurityConfig(
    android: AndroidConfig(
      packageName: 'com.example.app',
      signingCertHashes: ['SHA256:...'],
      allowedInstallers: [AppStore.googlePlay, AppStore.amazonAppstore],
    ),
    ios: IOSConfig(
      bundleIds: ['com.example.app'],
      teamId: 'ABC123',
    ),
    monitoringInterval: Duration(seconds: 30),
  ),
);

report.isPrivilegedAccess;
report.isRuntimeManipulated;
report.isDebuggerAttached;
report.isAnalysisEnvironment;
report.isIntegrityViolated;
report.detectedThreats; // List<Threat>

shield.threatStream.listen((Threat t) {
  switch (t.category) {
    case ThreatCategory.privilegedAccess:
    case ThreatCategory.runtimeManipulation:
    case ThreatCategory.untrustedSource:
    case ThreatCategory.integrityViolation:
    case ThreatCategory.analysisEnvironment:
    case ThreatCategory.debuggerAttached:
    case ThreatCategory.screenCapture:
  }
});

await shield.startMonitoring();
final ok = await shield.verifyBeforeSensitiveOp();
```

Channels: `MethodChannel` `flutter_security_shield/methods`, `EventChannel` `flutter_security_shield/threats`. All models override `==`, `hashCode`, `toString`, and are JSON-serializable.

## Evasion Resistance

- Redundant detectors per threat (Kotlin + NDK)
- Randomized timing on background monitoring thread
- Expected constants (cert hash, package name) stored XOR-obfuscated in native, never plain Dart
- Logic split across Kotlin + NDK (attacker must hook both)
- On-demand re-check API for sensitive flows

## pub.dev Publishing Requirements (target 140/160+ score)

- Unique package name (check `pub.dev/packages/<name>`; propose 3 alternatives)
- `pubspec.yaml`: 60–180 char description, semver `0.0.1`, `homepage`, `repository`, `issue_tracker`, `topics: [security, rasp, root-detection, jailbreak, anti-tamper]`, `platforms: android, ios`, SDK `>=3.3.0 <4.0.0`
- Zero `dart analyze` issues with `flutter_lints`
- `dart format --set-exit-if-changed .` clean
- Dartdoc `///` on every public API with examples (>20% coverage)
- **README.md**: badges, features, installation, quick-start, full API, threat model, detection capability matrix (category × platform × layer), supported platforms, limitations, contributing, license
- **CHANGELOG.md** in Keep-a-Changelog format
- **LICENSE** (MIT or Apache-2.0)
- Functional `example/` app with Material 3 dashboard showing live threat status per category, "Run full check" button; include screenshots in README
- Latest stable deps, sound null safety
- **GitHub Actions CI**: `flutter analyze`, `flutter test`, `dart format --set-exit-if-changed`, build example for Android + iOS, `flutter pub publish --dry-run`
- **PUBLISHING.md** checklist

## Testing

- `test/` with mocked MethodChannel (`TestDefaultBinaryMessengerBinding`)
- Android instrumentation tests for NDK under `android/src/androidTest/`
- iOS XCTest for Swift detectors
- Example app as integration smoke test

## Legal & Ethical

- README disclaimer: legitimate app hardening only; default is warn/degrade, never brick
- Cite public sources (OWASP MASTG, RootBeer, papers) in code comments
- Mention Google Play Integrity API and Apple App Attest / DeviceCheck as complementary server-side defenses
- Document that no client-side RASP is unbypassable against determined attackers

## Order of Work

1. Confirm unique package name on pub.dev; finalize `pubspec.yaml`
2. Scaffold federated plugin structure with `plugin_platform_interface`
3. Dart data models + public API with full dartdoc
4. MethodChannel + EventChannel wiring + mocked Dart tests
5. Android Kotlin detection layer (all categories)
6. Android NDK C++ hardening layer with CMake
7. iOS Swift/Obj-C detection layer (all categories)
8. Example app dashboard
9. README with detection capability matrix, CHANGELOG, LICENSE, PUBLISHING.md
10. GitHub Actions CI
11. `flutter pub publish --dry-run` — fix all warnings
12. Release `0.0.1`, iterate toward `1.0.0`

## Before Writing Code, Ask Me

1. Preferred package name + 2 backups?
2. Min Android SDK (suggest 21) and min iOS version (suggest 12.0)?
3. MIT or Apache-2.0?
4. Include Google Play Integrity API in v1 or defer?
5. GitHub org/username for repo URL?
6. Verified publisher domain on pub.dev?
7. Any detections to defer past v0.0.1?
8. Target Flutter/Dart SDK minimum versions?

Proceed step by step. Wait for my answers before scaffolding. Commit after each major step.
