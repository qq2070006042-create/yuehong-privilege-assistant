# dfroot LKM build branch (Yuehong)

Isolated build-only branch. Contains just the kernel module source and the
GitHub Actions recipe needed to compile the 8 GKI/KMI variants of `dfroot.ko`.

- `lkm/dfroot.c`, `lkm/Makefile`: DirtyFrag 1.19 LKM (GPL-2.0-only, upstream
  mitschud/DirtyFrag) plus the Yuehong VR extension (`df_vr_cfg` slot,
  `--vr-off/--vr-auto` support, BTF-based tracepoint funcs resolution).
- `.github/workflows/build-ko.yml`: matrix build in the same
  `ghcr.io/ylarod/ddk-min:<kmi>-20260828` images upstream uses; verifies the
  VR magic slot in every artifact before upload.

Artifacts: `df-lkm-android{12-5.10,13-5.10,13-5.15,14-5.15,14-6.1,15-6.6,16-6.12,17-6.18}`.
This branch carries no app code, no keys, no unrelated project history.
