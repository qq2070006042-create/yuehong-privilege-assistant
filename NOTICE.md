# Notices and attribution

月虹提权助手是一个按组件分别适用许可证或单独授权的组合工程。根目录 `LICENSE` 的 MPL-2.0 仅适用于本工程声明的自有集成/修改部分，不覆盖单独列明的第三方代码。
UHIDRoot 与 GhostKey 另按许可分域接入 ExtractKit-99491（GPL-2.0）与 ExtractKit（MIT）两个独立上游，见下方两节。

## Stellar

- Project: Stellar / Stellar-API
- Sources: https://github.com/roro2239/Stellar and https://github.com/roro2239/Stellar-API
- License: MPL-2.0

工程内置 Stellar Manager、Server 与 API，并将月虹提权助手作为唯一桌面入口。Stellar 文件及修改继续遵循 MPL-2.0。

## Shizuku

- Project: Shizuku
- Source: https://github.com/RikkaApps/Shizuku
- License: Apache-2.0

Stellar 保留的 Shizuku AIDL 与兼容层依照原始文件许可处理；文本见 `LICENSES/Apache-2.0.txt`。

## GhostLock

- Project: GhostLock-App
- Source: https://github.com/YuKongA/ghostlock-app
- Snapshot: user-provided archive, 2026-10-22; SHA-256 `953FA5F65F9AE6BAE79C16E4769F327A143F4DBB84729AA544C6141559FD4E4B`
- License: Apache-2.0

上游 Android App、profile-core、C++ Native、Rust OTA/image extractor、内核 profile 与许可证位于 `third_party/ghostlock`。应用模块作 Library/启动适配；细节见 `third_party/ghostlock/UPSTREAM_SOURCE.md`。许可证文本见 `LICENSES/GhostLock-Apache-2.0.txt`。

## GhostKey

- Project: GhostKey — CVE-2026-98260
- Source: https://github.com/Again1996-bit/CVE-2026-98260-GhostKey
- Vendored source: `third_party/ghostkey`
- License status: upstream repository has no formal `LICENSE` file. The project owner confirmed that separate authorization for public source redistribution has been obtained. This repository does not assign MPL-2.0, Apache-2.0, GPL, or another SPDX license to GhostKey files, and does not infer downstream rights beyond that separate authorization.

上游归属和集成范围保留于 `third_party/ghostkey/UPSTREAM_README.md`。有关许可状态的说明见 `LICENSE_REVIEW.md`。

## DirtyFrag VR and DFRoot

- DirtyFrag VR: https://github.com/DONGDERS/DirtyFalg-vr
- Intermediate DirtyFrag engine: https://github.com/mitschud/DirtyFrag
- DFRoot upstream: https://github.com/diabl0w/DFRoot
- Integrated snapshot: user-provided `DirtyFalg-vr-master.zip`, DirtyFrag v1.16-vr, version code 46; SHA-256 `B6997E293DFCC2D9FF252FA1E202900880A01FB40631E755F4F4BCF3CDCF5BDA`
- License: upstream repositories currently identify GPL-2.0; files retain their own notices where present. `LICENSES/GPL-2.0.txt` is included.

The DONGDERS README describes its source chain as mitschud/DirtyFrag based on DFRoot. The integrated manager package contains the DirtyFrag native chain and VR probe logic; `assistant/src/main/jni/vrext/` handles offset extraction. This attribution does not claim that every file originated directly from DFRoot. The `include.inc` file retains Odzhan's BSD-style notice.

## KSuRoot bundled payloads

- Project: KSuRoot
- Source: https://github.com/hmascs/KSuRoot/
- Snapshot: user-provided archive, 2026-09-29; SHA-256 `AE24388FEA5ED0E21EF4F344DB59CB05E7A6F60742C6BF052CE8F2B3413440FC`
- License: Apache-2.0

Only the bundled ARM64 payload components and their integrity metadata are retained. License text: `LICENSES/Apache-2.0.txt`.

Copyright remains with each respective author/contributor. See `LICENSE_REVIEW.md` and the included license files for the exact scope.

## ExtractKit（GhostKey · CVE-2026-98260 第二实现）

- Project: ExtractKit
- Source: https://github.com/Subtle-profound/ExtractKit
- Upstream snapshot: user-provided `ExtractKit-main.zip` (2026-12-04), 版本 9.26 / versionCode 214（CHANGELOG 至 9.61），SHA-256 `51F23522D487521A336BCE610121BE89D889000302BCD87BD82A132D468A1D0C`
- License: MIT（`LICENSES/ExtractKit-MIT.txt`；随 APK 副本 `ghostkey/licenses/ExtractKit-MIT.txt`）

本工程修改范围：ekcore 引擎与 98937 标定器源码接入 `third_party/ghostkey/app/src/main/cpp/ekcore/`，main 分别改名 `ekcore_main`/`calib98937_main` 编入 MIT 的 `libcve98260.so`，新增 `ekcore`/`calibrate-c` 子命令与 device.cfg 缺失拒跑守卫；`runtime_cfg.h`、`device_config.h`、`trace_layout.h` 字节不改；`ksu_stage.h` 替换为自写 fail-closed stub（MIT），生产交接使用独立分发的 GPL stage 资产，不链接进 MIT 可执行体。`ConfigGen.BUILTIN_PROFILES` 75 条转为 JSON 档案资产（MIT 数据）。上游预编译载荷、honor/perfprobe、Glass* UI、donate 二维码、对外授权 AIDL/Provider、固件索引一律不引入。参考/溯源区 `third_party/extractkit/`。

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。

## ExtractKit-99491（UHIDRoot · GPL-2.0）

- Project: ExtractKit-99491
- Source: https://github.com/Subtle-profound/ExtractKit-99491
- Upstream lineage: `payload/wacom-src/exp.c` 与随包二进制衍生自 woshigenm/CVE-2026-99491-FANXIAOCHAO（GPL-2.0-only），上游 NOTICE 原文保留在 `third_party/extractkit99491/NOTICE`
- Upstream snapshot: user-provided `ExtractKit-99491-main.zip` (2026-12-04), 版本 9.457 / versionCode 646，SHA-256 `A61342D5379463DDC2D293CB541CC2F47E11120D7746568D91B91F9AE2E464AD`
- License: GPL-2.0（随 APK 全文 `uhidroot_licenses/extractkit99491/LICENSE`）

本工程修改范围：ghost6.1 分支 13 文件与 `ko_patch.c` 源字节不改接入 `manager/src/main/jni/uhidroot/upstream/extractkit99491/`，入口改名 `uhidroot_ghost61_main`/`ko_patch_cli` 编入 GPL 的 `libuhidroot.so`，`ghost61` 自动分派仅命中已标定 build（6.1.128-g8a4968670f1c），未标定档案按上游语义拒跑；wacom 8 条档案与 ko-syms 作为数据资产接入 assistant；self-only stage 脚本 `ksu_stage.sh`（42,183 B，cross=0）以独立 GPL 资产分发并被 GhostKey ekcore 链复用；`ServerProfiles.list` 61 条仅转 JSON 数据资产进 GhostKey（出处单独声明，15 条 offsets-only 标 needsCalibration 跳过匹配）。上游 wacom C 分支缺头文件无法独立编译，本轮保留本地 exp.c 只消费其档案数据，C 分支延后；预编译载荷与 honor/perfprobe 不随包；固件索引默认不接。`libuhidroot.so` 为 GPL 组合作品，源码构建部分的完整对应源码随开源发布包交付（aapplle 预编译 tool 的对应源码缺口见 `uhidroot_licenses/aapplle/NOTICE`）。参考/溯源区 `third_party/extractkit99491/`。

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。
