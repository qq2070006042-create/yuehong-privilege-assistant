# GhostLock upstream source anchor

## LSPrivilege reference registration (2026-12-10, option A)

- Current upstream: https://github.com/LSPosed/LSPrivilege; the historical GhostLock URL redirects there.
- Fixed input: user-provided `LSPrivilege-main.zip`, SHA-256 `6e8561995343a8613dc1657cd533feb375d7eeb3440a3f604e7c2a0fd91a1b82`.
- Archive declaration: version `1.2`, Apache-2.0, Android API 31 minimum.
- Exact upstream commit: not established from this ZIP; recorded as null rather than inferred from its filename.
- Status: `profiles_synced` (2026-12-11). Only five kernel-profile assets and the profile index were synchronized; no Android/Kotlin/UI/Native/Rust source, manager detection, manifest query, locale resource, build dependency or executable was replaced.
- Option A preserves the GhostLock workbench name and existing introduction, module path, namespace, storage and protocol identifiers.
- The synchronized archive index contains 88 entries including four templates, compared with 83 including four templates before this batch. Five new profile files were imported and verified against the supplied archive after normalizing only the GhostLock/LSPrivilege comment label. These are inventory and parser-input checks, not device-validation results.
- Configuration migration and full runtime-source synchronization remain pending. Existing Android Library packaging, host API 29, manager selection contract and host protocol identifiers remain unchanged.
- Explicitly excluded from this batch: APatch/SukiSU manager recognition, additional APK `<queries>` declarations and Arabic/Spanish/Portuguese locale resources.
- The authoritative machine-readable record is `third_party/upstreams.json`; `tools/verify_upstreams.py` verifies provenance and preserved text contracts without extracting or executing the archive.

The sections below describe historical imports, not completion of the newly registered LSPrivilege snapshot.

## Historical imported snapshot (2026-11-16)

- Input archive: `D:\Users\王\Downloads\ghostlock-app-main.zip`, SHA-256 `B5ECF3176F228642B3AF67F0B300A42AA1921021211924755987A2F3A0AC1EAC`.
- Synced the upstream kernel-profile index and data: 80 release entries; the new `6.1.138-android14-11-g7b9e94e37cfa-mi.conf` and updated `6.1.145-android14-11-geaa643a2c0ee-ab14763719.conf` match the archive by SHA-256. `profile-core/src` (18 files) and `tools/extract_rs` (24 files) are unchanged and match the archive.
- Native source differs from the archive only in `src/core/attack/ops.cpp`: upstream's `late-load --kmi` change is kept, while manager package scans and default `ksud` fallbacks are excluded. The assistant workbench remains the sole source of manager package and executable `ksud` path; a missing/non-executable selected path fails rather than switching managers.
- The archive's SukiSU Ultra package-name entries in `ManagerScanner`, Manifest queries and Native lookup are not imported. The assistant already identifies the selected manager; GhostLock does not duplicate that detection. README wording now documents the workbench bridge.
- Validation: Release Kotlin compilation and ARM64 Native build passed; Rust extractor tests passed 44/44 in the source-sync validation; all 80 indexed profile references resolve. Android unit tests were not runnable offline because Robolectric 4.17 and profile-core JUnit/Hamcrest dependencies are absent from the local cache. The formal `v1.6.9 / versionCode 169` Release APK was built with `tools/build_fast.ps1 -Variant Release`; signature and all 10 required ARM64 Native libraries passed. No device install or privilege execution was performed. Build evidence: `.codex_transaction/20261116-v1.6.9-release/VERIFICATION.md`.

## Historical source snapshot (2026-10-22)

- Archive: `ghostlock-app-main (3).zip`, supplied on 2026-10-22
- SHA-256: `953FA5F65F9AE6BAE79C16E4769F327A143F4DBB84729AA544C6141559FD4E4B`
- Upstream app version name: `1.2`
- Application ID: `com.ghostlock.app`
- License: Apache-2.0

The archive hash matches the previously supplied `(2).zip`; the two archives are byte-for-byte identical.

## Synced source

- `app/src/main` and `app/src/test`: upstream app source and resources
- `profile-core/src`: upstream profile implementation and tests
- `src`: upstream C++ Native implementation
- `tools/extract_rs`: upstream Rust OTA/image extractor
- `LICENSE`: upstream license text

The five Native files that differed from the earlier local snapshot were replaced with the archive versions. The stale top-level `Makefile` and the assistant-side generated kernel gate were removed.

## YueHong integration

The upstream Android App module is built as an Android Library and merged into the YueHong assistant APK. The assistant button explicitly opens the upstream `com.ghostlock.app.ui.MainActivity`; no separate GhostLock APK or launcher entry is produced. The host APK uses its existing application ID and application class.

The packaging adapter removes the upstream Application registration so it can coexist with YueHong's `StellarApplication`; the GhostLock activity now creates the same upstream repository directly from `applicationContext`. The GhostLock activity keeps its upstream theme and is internal to the host app. Library BuildConfig fields preserve GhostLock's displayed version and Shizuku user-service version. The combined assistant APK supports Android 10 (API 29) and newer. GhostLock's system-bar appearance code uses AndroidX `WindowCompat` so it works below the upstream API 31 minimum; mode-specific Android 12 requirements remain enforced by those modes.

The Gradle module builds the Native executable and Rust extractor from the synced upstream sources. The embedded module lowers its library `minSdk` to match the host app. The `MainActivity` system-bar compatibility adaptation is the only additional Android runtime source change; later upstream profile additions are recorded below.

## Upstream repository sync

- Repository: https://github.com/YuKongA/ghostlock-app
- Reviewed upstream `main` at `437b3b257462e17d395cfd2cd8fb81536d6c6358` (2026-10-27).
- Synced the five upstream kernel profiles added since the 2026-10-22 source snapshot and their entries in `app/src/main/assets/kernel_profiles/index.conf`.
- The upstream changes in this range do not modify the embedded runtime Kotlin, Native, or Rust sources. Documentation, CI, and upstream developer-only files remain outside this assistant's embedded module.
- YueHong's Android Library/Activity packaging and assistant-specific OTA/provider adaptations remain unchanged.
