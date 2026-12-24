# Leshiy-AEGIS — Native Android Client (`dev.leshiy.aegis`)

Native Kotlin + Jetpack Compose Android VPN client (`applicationId = "dev.leshiy.aegis"`, `minSdk = 26`, `targetSdk = 35`). All protocol, cryptography, adaptive transport ladder, and TUN logic lives in the shared Rust workspace (`crates/leshiy-mobile`) exposed over a UniFFI bridge — no protocol logic is reimplemented in Kotlin.

The app version is derived automatically from the root workspace [`Cargo.toml`](../../Cargo.toml).

## Prerequisites

- **JDK 17** (required by the committed Gradle `9.8.0` wrapper and Android Gradle Plugin `9.4.1`).
- **Android SDK** (`ANDROID_HOME` configured; AGP downloads required platform/build-tools as needed).
- **Android NDK** (`ANDROID_NDK_HOME` pointing to an installed NDK, e.g., installed via `sdkmanager`).
- **Rust toolchain** (edition 2024; see [`rust-toolchain.toml`](../../rust-toolchain.toml)) with Android targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  cargo install cargo-ndk --locked
  ```

## Reproducible Build & Tests

From the repository root:

```bash
export JAVA_HOME=/path/to/jdk-17
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/<ndk-version>"

# Optional: embed this fork's minisign public key for verified in-app updates (see scripts/RELEASE.md)
# export AEGIS_MINISIGN_PUBKEY="<RW... base64 public key>"

# 1. Cross-compile libleshiy_mobile.so for arm64-v8a, armeabi-v7a, x86_64 and generate Kotlin UniFFI bindings
./scripts/build-android-jni.sh

# 2. Run Kotlin JVM unit tests and assemble debug APKs
cd apps/android
./gradlew testDebugUnitTest assembleDebug
# Output APKs:
#   app/build/outputs/apk/debug/app-{arm64-v8a,armeabi-v7a,x86_64,universal}-debug.apk
```

- Each per-ABI APK carries only that ABI's `libleshiy_mobile.so`, while `app-universal-*.apk` bundles all three ABIs.
- Release builds (`assembleRelease`) shrink resources and bytecode with R8 (keep rules for JNA, UniFFI bindings, and ML Kit are in [`app/proguard-rules.pro`](app/proguard-rules.pro)). Release APK signing is configured via `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` (unsigned when unset; see [`scripts/RELEASE.md`](../../scripts/RELEASE.md)).
- Generated native libraries (`app/src/main/jniLibs/`) and UniFFI Kotlin bindings (`app/src/main/java/uniffi/`) are git-ignored — always regenerate them with `./scripts/build-android-jni.sh`.

## Layout

- `app/src/main/java/dev/leshiy/` — `MainActivity`, `LeshiyVpnService` (establishes Android `VpnService` TUN with safe `MTU 1340` and dual in-tunnel DNS, hands fd to `leshiy-mobile`), `KeepalivePingReceiver` (Doze-aware keepalive), `NetworkRecovery`, `NetworkFingerprintHelper`, Quick Settings tile, widget, and boot receiver.
- `app/src/main/java/dev/leshiy/data/` — Encrypted `Vault` & `SplitStore`, `Profiles`, `TunnelRepository`, `AppPrefs`, `PerAppStore`, and `RuPresetApps.kt` (1-tap 43-RU-apps anti-ban exclude preset with undo).
- `app/src/main/java/dev/leshiy/ui/` — Jetpack Compose screens, ViewModels, QR import/export, cascade/provisioning flows, and `ui/theme/` (Deep Bog palette + vendored OFL fonts in `app/src/main/res/font/`).
- `app/src/main/java/dev/leshiy/update/` — In-app release checker and `minisign`-verified updater (fails closed unless `AEGIS_MINISIGN_PUBKEY` is embedded at build time).

## CI & Verification

- **Automated CI:** [`.github/workflows/android-ci.yml`](../../.github/workflows/android-ci.yml) runs `./scripts/build-android-jni.sh` and `./gradlew --no-daemon testDebugUnitTest assembleDebug` on every push to `main`/`master` and uploads `leshiy-aegis-android-debug-apk`.
- **Releases:** [`.github/workflows/android-release.yml`](../../.github/workflows/android-release.yml) builds release APKs on `android-v*` tags (fail-closed `minisign` signing on Stable `android-vX.Y.Z`; see [`scripts/RELEASE.md`](../../scripts/RELEASE.md)).
- **Live tunnel checks:** Run JVM unit tests locally via `./gradlew testDebugUnitTest`, and validate live VPN routing, split-tunnel exclusions, and Doze wakeups directly on an Android device or emulator.

License: **AGPL-3.0-only** — see [`LICENSE`](../../LICENSE).
