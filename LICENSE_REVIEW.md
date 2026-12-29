# 上游许可证核对

## Stellar

- 上游：https://github.com/roro2239/Stellar
- Stellar 修改部分：Mozilla Public License 2.0（MPL-2.0）。
- Stellar 中保留的 Shizuku 原始代码：Apache License 2.0。
- 本工程的月虹集成与修改部分继续采用 MPL-2.0。

## GhostLock

- 当前上游名称：LSPrivilege，https://github.com/LSPosed/LSPrivilege；历史地址：https://github.com/YuKongA/ghostlock-app。
- 许可证：Apache License 2.0。
- 上游许可证原文保存在 `third_party/ghostlock/LICENSE` 和 `LICENSES/GhostLock-Apache-2.0.txt`。
- 2026-12-10 按 A 方案保留月虹 GhostLock 名称。新输入 `LSPrivilege-main.zip` 只同步了五个兼容内核 profile，运行源码、配置及宿主适配未替换；详见 `third_party/ghostlock/UPSTREAM_SOURCE.md` 与 `third_party/upstreams.json`。

## Shark-Moto（独立提权模式）

- 上游：https://github.com/CYB3R0ID694/Shark-Moto；参考分支 `signature`。
- 固定输入：`Shark-Moto-signature.zip`，SHA-256 `7d2deb4cfdbf7af970276882c2966d7bd9908d7592738a23a6c800491e3ecb31`。
- 根 LICENSE 声明 GPL-3.0；其 NOTICE 为不同组件保留单独的许可证声明。
- 本次将归档内 247 个文件原样同步到 `third_party/shark-moto/source/`，包括源码、配置、文档、profiles 与预编译文件；根目录继续保留原始 `LICENSE`、`NOTICE` 和同步说明。
- 归属资料与运行集成分开登记；独立 `SHARK_MOTO` 模式打包 `third_party/shark-moto/local/` 重新构建的 6 个 runner、静态 profile 和 CVE61 所需 ko 资源，不打包上游预编译 runner、未启用的 universal ksud 或 SUSFS/VFS/hybridmount 扩展库；这些文件不进入 GhostLock/LSPrivilege 路径。管理器包名和 ksud 路径由工作台手动选择并在运行前核对，runner 缺失任一输入时失败退出。
- `local/rust-kplant` 与 `local/rust-k61821` 是基于上游 GPL-3.0 Rust/C 核心的本地修改边界，保留 CVE plant/late-load 与内核 profile 环境，移除管理器发现、包名查询、universal ksud、扩展加载、截图栈恢复、管理器拉起和 APK 安装旁路；C plant 输入仍引用未修改的 `source/exploit/src`。
- `third_party/shark-moto/core/` 迁入上游 `BootSymbolParser.kt` 的 boot/kernel 字节解析、kallsyms 恢复和内核配置生成部分，保留 GPL-3.0 归属；远程 profiles 同步、公共导出、管理器识别、Application/BootReceiver/TileService 不迁入。OTA 下载复用现有 Apache-2.0 GhostLock `OtaPayloadExtractor`，ROM V2 复用现有 Provider 契约；导入 profile 仅保存在应用私有目录。
- 明确排除 APatch/SukiSU 管理器识别、APK Manifest 包名查询、三种新增语言资源及独立 Application/BootReceiver/TileService 接入。

## KSuRoot bundled payloads

- 上游：https://github.com/hmascs/KSuRoot/
- 同步版本：2026-09-29 提供的 `KSuRoot-main.zip`（SHA-256 `AE24388FEA5ED0E21EF4F344DB59CB05E7A6F60742C6BF052CE8F2B3413440FC`）。
- 许可证：Apache License 2.0。
- 本工程仅保留随 APK 发布的 arm64-v8a 内置提权载荷及其校验信息，不包含动态载荷构建算法；完整许可证文本为 `LICENSES/Apache-2.0.txt`。

## DirtyFrag VR native chain

- DirtyFrag 上游：https://github.com/diabl0w/DFRoot（仓库标注 GPL-2.0）；其下游强化分支为 https://github.com/DONGDERS/DirtyFalg-vr，提权助手同步的是该 DirtyFrag VR 仓库提供的 v1.16-vr 源码，不是单独从 DFRoot 拉取的一份源码。
- 上游：https://github.com/DONGDERS/DirtyFalg-vr
- 同步版本：用户提供的 `DirtyFalg-vr-master.zip`，DirtyFrag `v1.16-vr`（46），ZIP SHA-256 `B6997E293DFCC2D9FF252FA1E202900880A01FB40631E755F4F4BCF3CDCF5BDA`。
- 集成位置：`manager/src/main/jni/dfroot/` 和 `assistant/src/main/jni/vrext/`。管理器包名与识别器返回的 ksud 路径由助手直接传递；启动器不重新扫描管理器或重新定位 SO。
- VR 偏移提取器使用本仓库 `third_party/ghostlock/tools/extract_rs/` 的 BootImage/BTF 与 OTA payload 解析代码；只从镜像内真实 BTF 读取 `tracepoint.funcs`，无 BTF 时返回错误，不使用猜测值。内核运行时模式直接读取当前内核 BTF。
- 对 `manager/src/main/jni/dfroot/ko/` 中八个预编译 KMI 模块的只读检查显示，它们都包含 `DF_VR_MAGIC` 标记及其后的两个配置字，并带有 VR 探针处理代码标识；与 `exp.c` 的配置槽扫描和写入逻辑相符。设备上的 KMI 兼容性仍需在目标设备验证。
- DirtyFrag `lkm/dfroot.c` 声明 GPL；`include.inc` 保留 Odzhan 的 BSD 风格许可头。
- 上游仓库根目录没有一份清晰、统一覆盖全部 DirtyFrag 文件的 LICENSE 文件。当前公开源码保留上述文件头，并将剩余文件标为“上游许可证待进一步核对”；DirtyFrag 代码不笼统声明为 MPL-2.0。
- 2026-12-11 基线同步：用户提供 `DirtyFrag-1.19.zip`（[mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag) release 1.19，versionCode 36，minSdk 31，ZIP SHA-256 `b8c646d95decec1b66867a2ae396dea37d815c176c78cd42dff3f4967fea2b89`）。该档案自带明确的 GPL-2.0-only 根 LICENSE，原文存 `third_party/dirtyfrag/LICENSE`；未改动快照 `third_party/dirtyfrag/source/`；采纳/保留清单见 `third_party/dirtyfrag/UPSTREAM.md`。
- 2026-12-18 master 快照复核：用户提供同仓库 `DirtyFrag-master.zip`（1.19 发布后的 master，versionName 1.19 / versionCode 36，SHA-256 `3c5b876ea7d96912c13aff9f23b3b1082706d06b6807aa23b4c3d9e2611aca93`）。102 个文件中 101 个与 1.19 档案字节一致，仅 `README.md` 不同，未引入任何上游 native/Java 变更；快照与注册表归档条目改记该档案，GPL-2.0-only LICENSE 原文不变（SHA-256 `81d2e2140695d3a3c76c1fa48b8fc34abfee067f6197812c3e842612be5c3ff6`，工作副本按归档 LF 字节恢复并经 `.gitattributes` 固定）。
- 许可证结论更新：1.19 基线文件按 GPL-2.0-only 归属；VR 链文件仍按 DirtyFalg-vr 的文件头归属（`lkm/dfroot.c` GPL 声明、`include.inc` Odzhan BSD 风格头）。组合产物 `libdfroot.so` 为 GPL 组合作品，完整对应源码随开源发布包交付；不并入根目录 MPL-2.0。
- ko 状态：运行时 8 个 KMI 模块为含 VR 配置槽的重建产物，未用上游 ko 替换（上游 ko 无 VR 槽）；`lkm/dfroot.c` 与 `lkm/Makefile` 的 1.19 改进已于 2026-12-11 经 GitHub Actions（run `48795922669`，上游同款 `ghcr.io/ylarod/ddk-min:<kmi>-20260828` 镜像）重编入全部 8 个 ko，替换前逐个核验 VR 槽/vermagic/build-id/节精简（8/8 PASS）；设备生效仍待真机验证。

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
- 源码缺口：上游 wacom-src C 分支缺 `ksu_boot.h`/`parked.h`/`profile.h` 等头文件无法独立编译，本轮保留本地 exp.c 只消费 wacom 档案数据；上游 wacom C 分支与 tracefs 自动选择延后（见事务目录 s0/FINDINGS.md）。预编译载荷（ek-w1-uid0-6.6 等）与 honor/perfprobe 一律不随包；固件索引 `fw_links.tsv`/`iknow.tsv` 默认不接。
- 编译适配：ghost61 链 7 个 .c 文件以 `-fno-lto` 编入（与上游无 LTO 构建一致；仅被裸汇编字符串引用的续点符号 `ghost_sig_after`/`ghost_sigframe_fill` 会被本仓库 LTO 标志误判死代码删除，导致链接失败）。源字节仍不改，其余实现的编译标志不变；见 `manager/src/main/jni/uhidroot/CMakeLists.txt` 注释。
- 参考/溯源区：`third_party/extractkit99491/`（含 UPSTREAM.md，不参与 Gradle 构建）。

## 组合发行方式

- 根目录 `LICENSE`：MPL-2.0。
- Stellar 与月虹修改文件：MPL-2.0。
- GhostLock、KSuRoot 与 Shizuku 文件：Apache-2.0。
- DirtyFrag VR 原生链：1.19 基线按上游 GPL-2.0-only LICENSE 归属，VR 链按 DirtyFalg-vr 文件头归属；`libdfroot.so` 为 GPL 组合作品，完整对应源码随开源发布包交付；不并入 MPL-2.0。
- ExtractKit（MIT）：ekcore/标定器与 75 条 builtin 档案数据归 MIT，仅进入 `libcve98260.so` 与 GhostKey 资产；MIT 可执行体不链接任何 GPL 代码。
- ExtractKit-99491（GPL-2.0）：ghost61/ko_patch 代码归 GPL，仅进入 `libuhidroot.so`；该 ELF 为 GPL 组合作品（aapplle 预编译 tool + Yunnijian/prague/本地 exp.c + ghost61/ko_patch），完整对应源码随开源发布包交付，GPL 义务按 aapplle 先例单独记录，不并入根目录 MPL-2.0。self-only stage 脚本以独立 GPL 资产分发；61 条 server 档案仅以数据形式进入 GhostKey 并单独声明出处。
- `NOTICE.md` 列出上游来源和本工程修改范围。
