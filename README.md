# 月虹提权助手后端利用链源码

本目录是从已提交的 v1.7.7 源码整理出的后端源码包：保留利用链、boot/OTA 偏移解析、内核档案/载荷、非可视运行适配器和许可证；不含首页、工作台、日志/设置页面、Android UI 资源、完整 manager/server 宿主、正式签名和 APK。

## 主线与上游同步

仓库 `main` 即后端利用链开源主线，后续上游更新以本目录结构为基线提交。同步时只纳入利用链、解析器、内核档案、载荷、非可视桥接和对应测试/许可证；不纳入客户端 UI、Android 应用宿主、私有成功上报、ROM V2 服务、发行签名或其他私有配置。

每次同步后应同时更新来源提交与 `SOURCE_MANIFEST.json`，复核 `EXPORT_PATCHES.md` 中的导出边界，并确认新增文件仍位于 `chains/`、`payloads/`、`bridge/`、`tests/` 或许可证/文档目录。当前发布版本为 `v1.7.7`（来源提交 `f7b413bc4141e09e24b55289045976563b51107d`）。

## 主要上游项目

- [Stellar](https://github.com/roro2239/Stellar) 与 [Stellar-API](https://github.com/roro2239/Stellar-API)：管理器、服务、API 与无线调试框架。
- [GhostLock / LSPrivilege](https://github.com/LSPosed/LSPrivilege)：当前 GhostLock 上游；历史地址为 [GhostLock-App](https://github.com/YuKongA/ghostlock-app)。
- [GhostKey](https://github.com/Again1996-bit/CVE-2026-98260-GhostKey)：GhostKey Native、profile、boot/OTA 解析与执行组件。
- [TimerRoot](https://github.com/173808933/TimerRoot)：TimerRoot 独立 Native 利用链与内核档案来源。
- [Shark-Moto](https://github.com/CYB3R0ID694/Shark-Moto)：Shark-Moto 后端利用链来源。
- [DirtyFrag VR](https://github.com/DONGDERS/DirtyFalg-vr)：DirtyFrag VR 及探针处理上游；其代码来源追溯至 [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag)，并基于 [DFRoot](https://github.com/diabl0w/DFRoot) 引擎。
- [KSuRoot](https://github.com/hmascs/KSuRoot/)：APK 内置载荷来源。
- [Shizuku](https://github.com/RikkaApps/Shizuku)：Stellar 兼容层中的原始 AIDL/组件来源。
- [ExtractKit](https://github.com/Subtle-profound/ExtractKit)：CVE-2026-98260 第二实现，MIT 部分分域进入 GhostKey。
- [ExtractKit-99491](https://github.com/Subtle-profound/ExtractKit-99491)：GPL-2.0 部分分域进入 UHIDRoot。
- UHIDRoot 路线来源：[Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491)、[ChaYeWuu/prague-CVE-2026-99491](https://github.com/ChaYeWuu/prague-CVE-2026-99491)、[aapplle/uhidroot](https://github.com/aapplle/uhidroot) 与 [Gitee CVE-2026-99491](https://gitee.com/xiaowan12/cve-2026-99491-kernel-elevate)。

第三方来源、改动范围和许可证边界见 `NOTICE.md`、`LICENSE_REVIEW.md`、`LICENSES/` 与各 `UPSTREAM_*.md` 文件。

## 链路组成

- `chains/ghostlock/`：GhostLock Native 核心、profile 数据与解析/执行后端。
- `chains/ghostkey/`：GhostKey Native、内置档案、boot/profile 后端；TimerRoot 以独立 Native 与档案保留。
- `chains/dirtyfrag-vr/`：DirtyFrag/DFRoot Native、VR 偏移解析器和后端 runner。
- `chains/uhidroot/`：UHIDRoot Native、Gitee 99491 后端、profile/校准数据与 runner。
- `chains/shark-moto/`：Shark-Moto 后端 runner 与 payload。
- `payloads/`：链路所需 Native payload 二进制。
- `bridge/`：Stellar shell/API 的非可视调用桥接代码。

## 开源边界

本包不提供完整 APK 工程或独立 Android 宿主。它不包含私有成功上报、ROM V2 OTA 解析服务、发行密钥或应用页面。导出时仅在副本中去除了 DirtyFrag 私有成功上报调用，并把 UHIDRoot 无输入分支收敛为 `UNSUPPORTED`；详细差异见 `EXPORT_PATCHES.md`。原权威客户端仓库与正式 APK 未修改。

来源提交：`f7b413bc4141e09e24b55289045976563b51107d`（`v1.7.7 / versionCode 177`）。
每个源文件的来源路径和 SHA-256 见 `SOURCE_MANIFEST.json`。
