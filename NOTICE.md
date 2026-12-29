# Notices and attribution

## 月虹提权助手

月虹提权助手是基于 Stellar、KSuRoot 与 DirtyFrag VR 集成和扩展的 Android 工程。GhostLock 的 Android Activity、profile/OTA 解析、Native 核心和 Rust 提取器来自上游源码，并通过按钮在同一 APK 中打开；助手没有另行实现这些 GhostLock 流程。UHIDRoot 与 GhostKey 另按许可分域接入 ExtractKit-99491（GPL-2.0）与 ExtractKit（MIT）两个独立上游，见下方两节。

本工程的月虹集成与修改部分采用 Mozilla Public License 2.0。完整文本位于根目录 `LICENSE` 与 `LICENSES/MPL-2.0.txt`。

## Stellar

- Project: Stellar
- Author: roro2239 and contributors
- Source: https://github.com/roro2239/Stellar
- License for Stellar modifications: Mozilla Public License 2.0

本工程以内置方式集成 Stellar Manager、Server 与 API，并将月虹提权助手页面作为唯一桌面入口。Stellar 文件及其修改继续遵循 MPL-2.0。

## Stellar API

- Project: Stellar-API
- Source: https://github.com/roro2239/Stellar-API
- Vendored revision: `e22b3a0c76305c57a36696b069938d3c356a290b`
- License: Mozilla Public License 2.0

## Shizuku

- Project: Shizuku
- Author: RikkaApps and contributors
- Source: https://github.com/RikkaApps/Shizuku
- License: Apache License 2.0

Stellar 保留的 Shizuku AIDL 与兼容层继续遵循 Apache-2.0。完整文本位于 `LICENSES/Apache-2.0.txt`。

## GhostLock

- Project: GhostLock-App (upstream now named LSPrivilege)
- Current upstream: https://github.com/LSPosed/LSPrivilege
- Historical source: https://github.com/YuKongA/ghostlock-app
- Upstream snapshot: user-provided `ghostlock-app-main (3).zip` (2026-10-22), SHA-256 `953FA5F65F9AE6BAE79C16E4769F327A143F4DBB84729AA544C6141559FD4E4B`
- License: Apache License 2.0

上游 App、profile-core、C++ Native 核心、Rust 镜像/OTA 提取器、内核 profile 和许可证随源码交付；源码位于 `third_party/ghostlock`。Android 模块以 Library 合入月虹 APK，当前由月虹工作台承载，并保留月虹的 OTA 来源及所选管理器桥接。2026-12-10 仅从 LSPrivilege 附件同步了五个兼容内核 profile，工作台名称和运行实现未变；没有将新附件标记为完成运行源码同步。历史导入记录见 `third_party/ghostlock/UPSTREAM_SOURCE.md`，原许可证文本位于 `LICENSES/GhostLock-Apache-2.0.txt`。

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。

## Shark-Moto (independent mode)

- Project: Shark-Moto / Shark Neo
- Source: https://github.com/CYB3R0ID694/Shark-Moto
- Reference branch: `signature`
- Input archive: user-provided `Shark-Moto-signature.zip`, SHA-256 `7d2deb4cfdbf7af970276882c2966d7bd9908d7592738a23a6c800491e3ecb31`
- Root license declaration: GPL-3.0; component declarations remain in the original NOTICE.

本次将归档内 247 个文件原样保存于 `third_party/shark-moto/source`，并新增独立 `SHARK_MOTO` 提权模式；`third_party/shark-moto/local/` 重新构建的 6 个 runner、静态 profile 与 CVE61 所需 ko 资源由该模式按需使用，不并入 GhostLock/LSPrivilege。本地 Rust wrapper 保留上游 GPL-3.0 CVE plant/late-load 核心与内核 profile 环境，C plant 输入仍引用未修改的 vendor snapshot；移除管理器发现、包名查询、universal ksud、SUSFS/VFS/hybridmount 加载、截图栈恢复、管理器拉起和 APK 安装旁路。`third_party/shark-moto/core/` 迁入上游 `BootSymbolParser.kt` 的 boot/kernel 字节解析与内核配置生成部分（GPL-3.0），不包含远程同步、公共导出或管理器识别。工作台所选管理器包名及 ksud 路径传给模式并核对 runner 解析结果；缺失时失败退出，不回退到内置 ksud。管理器识别、Manifest 包名查询、三种新增语言资源及独立 Application 组件均未导入。登记状态、构建和设备验证分开记录，权威状态为 `integrated`。

## KSuRoot bundled payload components

- Project: KSuRoot
- Source: https://github.com/hmascs/KSuRoot/
- Upstream snapshot: provided archive (2026-09-29) (`KSuRoot-main.zip`, SHA-256 `AE24388FEA5ED0E21EF4F344DB59CB05E7A6F60742C6BF052CE8F2B3413440FC`)
- License: Apache License 2.0

本工程仅保留随 APK 发布的 arm64-v8a 内置提权载荷及其目录校验信息；不包含 KSuRoot 的动态构建算法、页面、Provider 或在线下载逻辑。完整许可证文本位于 `LICENSES/Apache-2.0.txt`。

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。

## DirtyFrag VR native chain

- Project: DirtyFrag VR
- Upstream lineage: [DFRoot](https://github.com/diabl0w/DFRoot); DirtyFrag VR describes itself as a hardened fork of DFRoot.
- Source: https://github.com/DONGDERS/DirtyFalg-vr
- Synced source: user-provided `DirtyFalg-vr-master.zip` (DirtyFrag v1.16-vr, version code 46, SHA-256 `B6997E293DFCC2D9FF252FA1E202900880A01FB40631E755F4F4BCF3CDCF5BDA`)
- Included files: `manager/src/main/jni/dfroot/` contains the DirtyFrag native chain and VR probe handling; `assistant/src/main/jni/vrext/` parses the offset from boot images and OTA payloads. The assistant passes the selected manager package and recognized ksud path directly to the mode.
- Build status: all eight checked-in KMI modules contain the VR configuration marker and slot expected by `exp.c`, along with VR probe handling code. This confirms the packaged modules expose the VR configuration interface; compatibility still depends on the target device's KMI and requires device-level validation.
- License status: The DFRoot repository identifies its license as GPL-2.0. In the integrated DirtyFrag VR tree, `lkm/dfroot.c` declares GPL and `include.inc` retains an Odzhan BSD-style license header. The DirtyFrag VR repository does not expose one clear root-level LICENSE covering every file, so the remaining DirtyFrag files are retained with an explicit “upstream license pending further verification” note in `LICENSE_REVIEW.md`. These files are not relicensed as MPL-2.0.
- 2026-12-11 base sync: user-provided `DirtyFrag-1.19.zip` from [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag) (release 1.19, version code 36, minSdk 31, SHA-256 `b8c646d95decec1b66867a2ae396dea37d815c176c78cd42dff3f4967fea2b89`). This archive carries an explicit GPL-2.0-only root LICENSE, preserved at `third_party/dirtyfrag/LICENSE`; the untouched upstream snapshot is `third_party/dirtyfrag/source/` and the merge record is `third_party/dirtyfrag/UPSTREAM.md`.
- 2026-12-18 master snapshot check: user-provided `DirtyFrag-master.zip` from the same repository (`master` after release 1.19, still versionName 1.19 / versionCode 36, SHA-256 `3c5b876ea7d96912c13aff9f23b3b1082706d06b6807aa23b4c3d9e2611aca93`). 101 of 102 files are byte-identical to the 1.19 archive; the only delta is `README.md`, so no native or Java upstream change was imported. The snapshot and the registry archive entry now record this archive; the GPL-2.0-only LICENSE bytes are unchanged (`81d2e2140695d3a3c76c1fa48b8fc34abfee067f6197812c3e842612be5c3ff6`).
- Adopted 1.19 fixes: waitpid/bind failure handling, largest ko_target candidate selection (Galaxy Tab S11), dual-property GKI fallback via `__system_property_get`, nearest-KMI module selection (`ko_select.h`) with guess logging, libbase.so hook fallback, port validation, ENOENT-tolerant module disabling, ELF name short-read termination, push/pop macro fix, simplified `patch_fn_ret_zero`, avc_has_perm fallback for SELINUX_DEVELOP=n kernels, and a `module_exit` stub for CFI jump-table safety.
- The VR chain (W1c probe disarm, `df_vr_cfg`, runtime BTF auto-resolve, dfm7/dfme3 policy-reload semantics) remains attributed to DONGDERS/DirtyFalg-vr v1.16-vr. The eight runtime KMI modules in `manager/src/main/jni/dfroot/ko/` are local rebuilds carrying the VR configuration slot and are NOT replaced by the upstream modules; the merged `lkm/dfroot.c` 1.19 improvements were rebuilt into all eight runtime ko via GitHub Actions on 2026-12-11 (run 48795922669, upstream-identical `ghcr.io/ylarod/ddk-min:<kmi>-20260828` images), each verified for the VR slot, vermagic, build-id and section diet before replacement; on-device effect still requires real-device validation.

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。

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

本工程修改范围：ghost6.1 分支 13 文件与 `ko_patch.c` 源字节不改接入 `manager/src/main/jni/uhidroot/upstream/extractkit99491/`，入口改名 `uhidroot_ghost61_main`/`ko_patch_cli` 编入 GPL 的 `libuhidroot.so`，`ghost61` 自动分派仅命中已标定 build（6.1.128-g8a4968670f1c），未标定档案按上游语义拒跑；wacom 8 条档案与 ko-syms 作为数据资产接入 assistant；self-only stage 脚本 `ksu_stage.sh`（42,183 B，cross=0）以独立 GPL 资产分发并被 GhostKey ekcore 链复用；`ServerProfiles.list` 61 条仅转 JSON 数据资产进 GhostKey（出处单独声明，15 条 offsets-only 标 needsCalibration 跳过匹配）。上游 wacom C 分支缺头文件无法独立编译，本轮保留本地 exp.c 只消费其档案数据，C 分支延后；预编译载荷与 honor/perfprobe 不随包；固件索引默认不接。`libuhidroot.so` 为 GPL 组合作品，完整对应源码随开源发布包交付。参考/溯源区 `third_party/extractkit99491/`。

版权归各自贡献者所有。各文件继续适用其原有许可证；本说明不替代许可证正文。
