# Export-only adjustments

- `chains/dirtyfrag-vr/android-backend/DirtyFragVrRunner.java`: Removed two private success-reporting calls and their import; native run/result logic is unchanged.
- `chains/shark-moto/android-backend/SharkMotoRunner.kt`: Removed the private ROM V2 content-provider fallback; built-in, parsed boot, imported cache and explicit OTA paths remain.
- `chains/ghostlock/android-backend/data/AndroidGhostlockRepository.kt`: Replaced the private ROM OTA provider lookup with an explicit unavailable result; exploit execution and explicit OTA inputs remain.
- `chains/uhidroot/android-backend/UhidRootSourcePolicy.kt`: Changed the no-input route from private ROM V2 resolver to UNSUPPORTED.
- `chains/uhidroot/android-backend/UhidRootPreparation.kt`: Removed the private ROM V2 resolver branch; exact builtin, local boot, cache and explicit OTA paths remain.
- `tests/uhidroot/UhidRootSourcePolicyTest.kt`: Updated no-input expectation to UNSUPPORTED.
- `chains/dirtyfrag-vr/offset-extractor/Cargo.toml`: remapped the local `ghostlock-extract` path to the exported package layout.
- `chains/dirtyfrag-vr/UPSTREAM.md`: replaced internal sync/build notes with a public provenance and license summary.
- `chains/dirtyfrag-vr/offset-extractor/Cargo.lock`: retained Cargo’s resolved `zstd` dependency update required by the exported parser graph; `cargo test --offline --locked` is the reproducibility check.
