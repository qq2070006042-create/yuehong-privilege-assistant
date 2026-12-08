# 开源发行说明

本地 GitHub 开源副本准备为月虹提权助手 `v1.7.4`（`versionCode 174`），最低 Android 10/API 29。源码来自权威开发仓库的已提交公开部分，并在此前私有配置清理基础上进一步删除全部月虹自写的服务器协议/验证/加固层。

## 私有内容边界

- 已删除月虹自写的客户端身份与官方签名校验、设备请求证明、兼容性/模式推荐/成功上报协议、ROM V2 运营解析与 GhostLock OTA 内容提供者，及对应 BuildConfig 字段、manifest 组件与全部调用点；仅保留上游开源引擎与驱动它们的本地集成代码。不得从权威私有源码重新带回。
- 不含 `server.properties`、发行签名属性/密钥库、运营域名、私有频道链接、正式服务配置、APK/AAB、R8 mapping、构建缓存、调试日志或 `.codex_transaction`。
- 不含 `server.properties.example`：自写服务层已删除，无代码读取该配置；联网下载仅使用公开 HTTPS 地址。
- 不含仅供月虹正式版使用的 `tools/build_fast.ps1`。

## v1.7.4 公开同步

- 同步 UHIDRoot Release 日志瘦身与单一 Native 后端的 AES-256-GCM 密钥分片包装；根工程版本更新为 `174 / v1.7.4`。
- `manager/build.gradle` 保留公开 `out/apk` 复制行为，移除正式 launcher/登记注释与启动验证证书注释；运行时 `UhidRootRunner` 从分片资产还原私有临时文件，并在结束后删除。
- 未带回启动验证/频道门禁、启动统计上报、私有 BuildConfig 字段、`server.properties`、正式构建入口或登记材料。
- 分片包装用于防直接明文读取，不是真正对外保密私钥；密钥材料仍随 APK 分发。源码构建产物与既有正式成品不得混同，发布以实际成品校验为准。

## 上游与许可证

新增 GhostKey 上游：<https://github.com/Again1996-bit/CVE-2026-98260-GhostKey>。其源码再分发权限已由项目所有者确认；上游没有正式 `LICENSE` 文件，因此不将 GhostKey 改标为 MPL-2.0，也不推定下游有额外使用权。

新增 DirtyFrag 引擎来源 DFRoot：<https://github.com/diabl0w/DFRoot>。DirtyFrag VR 直接来源仍记为 <https://github.com/DONGDERS/DirtyFalg-vr>，其 README 描述的引擎链还包括 <https://github.com/mitschud/DirtyFrag>。完整许可证范围见 `NOTICE.md`、`LICENSE_REVIEW.md`、`LICENSES/`。

新增 UHIDRoot 统一后端上游：aapplle/uhidroot（6.6 预编译 tool）、Yunnijian/CVE-2026-99491、ChaYeWuu/prague-CVE-2026-99491。许可与来源文件见 `third_party/uhidroot/` 与 `assistant/src/main/assets/uhidroot_licenses/`；aapplle 6.6 预编译 tool 的对应源码缺口与再分发限制记录于 `uhidroot_licenses/aapplle/NOTICE`。

新增 ExtractKit（CVE-2026-98260 第二实现）：MIT。ekcore/标定器源码与 75 条 builtin 档案数据仅进入 GhostKey 的 MIT 可执行体与资产；文本见 `LICENSES/ExtractKit-MIT.txt`。

新增 ExtractKit-99491：GPL-2.0。ghost61/ko_patch 源码仅进入 GPL 的 `libuhidroot.so`；wacom 档案、self-only stage 脚本与 61 条 server 档案数据按 `LICENSE_REVIEW.md` 分域归属。

## 发布前检查

```powershell
pwsh -NoProfile -File .\tools\verify_public_source.ps1
```

## GPL / MIT 新增文件的源码发布义务

- `libuhidroot.so` 是 GPL-2.0 组合作品（aapplle 预编译 tool + Yunnijian/prague/本地 exp.c + ExtractKit-99491 ghost61/ko_patch）。开源发布包交付源码构建部分的完整对应源码：`manager/src/main/jni/uhidroot/`（含 `upstream/extractkit99491/`）；随包 GPL 资产（`uhidroot_stage/ksu_stage.sh`、`uhidroot_licenses/extractkit99491/`）一并交付。aapplle 6.6 预编译 tool 的对应源码未随上游公开，其缺口与再分发限制如实记录于 `assistant/src/main/assets/uhidroot_licenses/aapplle/NOTICE`。GPL 义务按 aapplle 先例单独记录，不并入根目录 MPL-2.0。
- `libcve98260.so` 保持 MIT：新增 `third_party/ghostkey/app/src/main/cpp/ekcore/` 源码、`kernel_profiles_ek/` 136 条档案 JSON（75 MIT + 61 GPL 数据，出处逐条标注）与 `licenses/` 资产随源码交付；MIT 可执行体不链接 GPL 代码，GPL stage 脚本仅作为独立资产在运行时部署。
- 两个参考/溯源区 `third_party/extractkit/`、`third_party/extractkit99491/`（含 UPSTREAM.md、LICENSE、SHA-256 清单指针）随源码交付，不参与 Gradle 构建。

打包使用当前提交的 Git 跟踪文件，不把 `.git`、未跟踪文件或忽略文件放进 ZIP。发布前复核版本字段、上游链接、许可证清单以及公开源码扫描结果。该本地副本不会自动推送 GitHub。
