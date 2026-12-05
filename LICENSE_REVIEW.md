# 上游许可证核对

## 本工程与 Stellar

- 本工程根目录 `LICENSE` 为 MPL-2.0，适用于本项目声明的自有集成与修改部分；Stellar/其 API 的对应源码继续按 MPL-2.0 处理。
- Shizuku 原始 AIDL/兼容代码按 Apache-2.0 处理，文本见 `LICENSES/Apache-2.0.txt`。

## GhostLock

- 上游：https://github.com/YuKongA/ghostlock-app
- 许可证：Apache-2.0；上游许可证保存在 `third_party/ghostlock/LICENSE` 和 `LICENSES/GhostLock-Apache-2.0.txt`。
- 集成说明：`third_party/ghostlock/UPSTREAM_SOURCE.md`。

## GhostKey

- 上游：https://github.com/Again1996-bit/CVE-2026-98260-GhostKey
- 集成目录：`third_party/ghostkey/`。
- 上游仓库当前没有正式 `LICENSE` 文件，README 中的授权研究/自用说明不等同于一份开源许可证。
- 项目所有者确认已取得公开再分发该源码的单独授权。该确认只记录再分发依据；没有将 GhostKey 改标为 MPL-2.0，也不推定下游获得超出该授权范围的修改、再许可或商用权利。

## DirtyFrag VR / DFRoot

- DirtyFrag VR 上游：https://github.com/DONGDERS/DirtyFalg-vr
- 中间引擎：https://github.com/mitschud/DirtyFrag
- 上游来源链：DONGDERS README 说明其基于 mitschud/DirtyFrag，而该引擎基于 https://github.com/diabl0w/DFRoot 的 DFRoot 引擎。
- 当前上游仓库页面均标示 GPL-2.0；对应文本见 `LICENSES/GPL-2.0.txt`。本地同步快照为用户提供的 `DirtyFalg-vr-master.zip`（v1.16-vr / 46，SHA-256 `B6997E293DFCC2D9FF252FA1E202900880A01FB40631E755F4F4BCF3CDCF5BDA`）。
- 集成目录：`manager/src/main/jni/dfroot/` 与 `assistant/src/main/jni/vrext/`。文件头中另有 Odzhan BSD 风格许可声明；保留原始文件头，不把所有文件笼统描述为直接源自 DFRoot。

## KSuRoot

- 上游：https://github.com/hmascs/KSuRoot/
- 快照：用户提供的 `KSuRoot-main.zip`（2026-09-29，SHA-256 `AE24388FEA5ED0E21EF4F344DB59CB05E7A6F60742C6BF052CE8F2B3413440FC`）。
- 许可证：Apache-2.0；文本见 `LICENSES/Apache-2.0.txt`。本工程仅保留随 APK 发布的 ARM64 载荷组件及其校验信息。

## ExtractKit（CVE-2026-98260 第二实现 → GhostKey）

- 上游：https://github.com/Subtle-profound/ExtractKit
- 同步版本：用户提供的 `ExtractKit-main.zip`（2026-12-04 取回），版本 9.26 / versionCode 214（CHANGELOG 至 9.61），ZIP SHA-256 `51F23522D487521A336BCE610121BE89D889000302BCD87BD82A132D468A1D0C`。
- 许可证：MIT。原文保存在 `LICENSES/ExtractKit-MIT.txt` 与 `third_party/extractkit/LICENSE`；随 APK 分发副本位于 ghostkey 资产 `licenses/ExtractKit-MIT.txt`。
- 分域去向：仅进入 GhostKey 的 MIT 可执行体 `libcve98260.so`。ekcore 引擎（`cve-2026-98260-uid0.c`，main 改名 `ekcore_main`）与 98937 标定器（`cve-2026-98937-calib.c`，`calibrate-c` 子命令，仅标定不提权）位于 `third_party/ghostkey/app/src/main/cpp/ekcore/`；`runtime_cfg.h`、`device_config.h`、`trace_layout.h` 字节不改；`ksu_stage.h` 替换为自写 fail-closed stub（MIT）。
- 档案数据：`ConfigGen.BUILTIN_PROFILES` 75 条转为 JSON 资产（MIT 数据），落在 `third_party/ghostkey/app/src/main/assets/kernel_profiles_ek/`，每条 `source` 字段标明出处。
- 不引入：预编译载荷、honor/perfprobe（仅预编译无源）、Glass* UI、donate 二维码、`ExtractUserService`/`IExtractService.aidl` 对外授权入口、固件索引。
- 参考/溯源区：`third_party/extractkit/`（含 UPSTREAM.md，不参与 Gradle 构建）。

## ExtractKit-99491（GPL-2.0 → UHIDRoot；附带档案数据 → GhostKey）

- 上游：https://github.com/Subtle-profound/ExtractKit-99491
- 同步版本：用户提供的 `ExtractKit-99491-main.zip`（2026-12-04 取回），版本 9.457 / versionCode 646，ZIP SHA-256 `A61342D5379463DDC2D293CB541CC2F47E11120D7746568D91B91F9AE2E464AD`。
- 许可证：GPL-2.0。仓库整体 GPL 的缘由是其 `payload/wacom-src/exp.c` 与随包二进制衍生自 woshigenm/CVE-2026-99491-FANXIAOCHAO（GPL-2.0-only）；上游 NOTICE 原文保留在 `third_party/extractkit99491/NOTICE`。完整 GPL 文本随 assistant 资产 `uhidroot_licenses/extractkit99491/LICENSE` 分发。
- 分域去向（代码只进 GPL ELF）：ghost6.1 分支 13 文件与 `ko_patch.c` 编入 GPL 的 `libuhidroot.so`（`manager/src/main/jni/uhidroot/upstream/extractkit99491/`），源字节不改、入口改名；wacom 8 条档案 JSON 与 ko-syms 作为数据资产进 `assistant/src/main/assets/uhidroot_profiles/wacom/`、`uhidroot_kosyms/`；self-only stage 脚本 `ksu_stage.sh`（42,183 B，cross=0，不写 /data/adb）以独立 GPL 资产分发（`assistant/src/main/assets/uhidroot_stage/`），运行时由宿主部署，同时被 GhostKey ekcore 链复用，但不链接进 MIT 可执行体。
- 附带数据分域：`ServerProfiles.list` 61 条仅转 JSON 数据资产进 GhostKey `kernel_profiles_ek/`（与 ExtractKit 75 条分开记录出处，GPL Kotlin 代码不进入 MIT 模块）；其中 15 条 offsets-only 标 `needsCalibration`，匹配跳过、不下发。
- 源码缺口：上游 wacom-src C 分支缺 `ksu_boot.h`/`parked.h`/`profile.h` 等头文件无法独立编译，本轮保留本地 exp.c 只消费 wacom 档案数据；上游 wacom C 分支与 tracefs 自动选择延后。预编译载荷（ek-w1-uid0-6.6 等）与 honor/perfprobe 一律不随包；固件索引 `fw_links.tsv`/`iknow.tsv` 默认不接。
- 编译适配：ghost61 链 7 个 .c 文件以 `-fno-lto` 编入（与上游无 LTO 构建一致；仅被裸汇编字符串引用的续点符号 `ghost_sig_after`/`ghost_sigframe_fill` 会被本仓库 LTO 标志误判死代码删除，导致链接失败）。源字节仍不改，其余实现的编译标志不变；见 `manager/src/main/jni/uhidroot/CMakeLists.txt` 注释。
- 参考/溯源区：`third_party/extractkit99491/`（含 UPSTREAM.md，不参与 Gradle 构建）。

## 组合发行边界

- MPL-2.0：根许可证声明的月虹集成/修改部分与相应 Stellar 文件。
- Apache-2.0：Shizuku、GhostLock、KSuRoot 对应组件。
- GPL-2.0：DirtyFrag VR / DFRoot 来源链中适用的文件；文本见 `LICENSES/GPL-2.0.txt`，并保留逐文件额外许可头。
- GhostKey：没有上游正式开源许可证；仅依项目所有者确认的单独源码再分发授权纳入，不标为 MPL-2.0，亦不推定下游再利用权。
- ExtractKit（MIT）：ekcore/标定器与 75 条 builtin 档案数据归 MIT，仅进入 `libcve98260.so` 与 GhostKey 资产；MIT 可执行体不链接任何 GPL 代码。
- ExtractKit-99491（GPL-2.0）：ghost61/ko_patch 代码归 GPL，仅进入 `libuhidroot.so`；该 ELF 为 GPL 组合作品（aapplle 预编译 tool + Yunnijian/prague/本地 exp.c + ghost61/ko_patch），源码构建部分的完整对应源码随开源发布包交付，GPL 义务按 aapplle 先例单独记录（见 `third_party/uhidroot/` 与 `assistant/src/main/assets/uhidroot_licenses/`），不并入根目录 MPL-2.0。aapplle 6.6 预编译 tool 的对应源码缺口与再分发限制如实记录于 `uhidroot_licenses/aapplle/NOTICE`。self-only stage 脚本以独立 GPL 资产分发；61 条 server 档案仅以数据形式进入 GhostKey 并单独声明出处。

完整来源和修改范围见 `NOTICE.md`。不同组件的许可证/授权不可互相替代。
