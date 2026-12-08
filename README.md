# 月虹提权助手

月虹提权助手是面向用户自有或明确授权设备的 Android 提权工作台，支持 Stellar、DirtyFrag VR、GhostLock、GhostKey、vivo/iQOO 有线模式与 UHIDRoot。Root 管理器与提权模式在同一工作台选择，页面只显示当前模式的操作控件。

- 应用 ID：`roro.stellar.yuehong`
- 当前源码版本：`v1.7.4`（`versionCode 174`）
- 最低系统：Android 10（API 29）；具体模式可能有更高要求
- 目标系统：Android API 37
- ABI：`arm64-v8a`
- 唯一桌面入口：`roro.stellar.yuehong.activities.MainActivity`

版本唯一来源是根工程 `build.gradle` 的 `yuehongVersionName / yuehongVersionCode`；`assistant` 与 `manager` 不得分别硬编码版本。

## 模式概览

- **Stellar**：通过应用内无线调试激活 Stellar 特权服务，提供本地/内置载荷和命令工作台。
- **DirtyFrag VR**：基于 DirtyFrag（CVE-2026-43284），支持用户手动启用 VR 探针处理，并通过运行内核 BTF、boot.img/OTA 解析或手动输入获取偏移。
- **GhostLock**：基于 GhostLock（CVE-2026-43499）；按缓存、APK 内置精确 profile、用户 OTA 链接的顺序准备 profile。
- **GhostKey**：基于 GhostKey（CVE-2026-98260）与 shell；支持内置 profile、用户提供 boot.img 或 OTA 链接。
- **vivo/iQOO 有线**：通过对应载荷与双设备 OTG/USB 连接完成操作。
- **UHIDRoot**：通过 CVE-2026-99491 漏洞与 Shell 完成提权，推荐高版本系统使用；依赖 Stellar 自激活权限通道，没有相应权限时停止，不回退到其他通道。当前源码构建单一 Native 后端，载荷采用 AES-256-GCM 密钥分片包装。

各模式的设备兼容性、内核范围和必要前置条件以对应上游及应用中的检查为准。Root 提权可能导致设备重启、临时失去响应或无法启动；仅在自有或明确获授权设备上使用，并提前准备恢复方式。

## 源码结构

```text
assistant/   月虹提权助手 UI、模式选择、本地载荷与 UHIDRoot 运行辅助
manager/     Android 宿主、无线调试、授权、工作台与 Native 代码
server/      Stellar 特权服务
api/         固定版本的 Stellar API、AIDL、Provider 与共享代码
shizuku/     Stellar 内部使用的 Shizuku 兼容层
third_party/ 上游 GhostLock、GhostKey、UHIDRoot、ExtractKit 与 ExtractKit-99491 源码
LICENSES/    第三方许可证文本
```

## 主要上游项目

- [Stellar](https://github.com/roro2239/Stellar) 与 [Stellar-API](https://github.com/roro2239/Stellar-API)：内置管理器、服务、API 与无线调试框架。
- [GhostLock-App](https://github.com/YuKongA/ghostlock-app)：GhostLock 界面、profile、OTA 解析与 Native 核心。
- [GhostKey](https://github.com/Again1996-bit/CVE-2026-98260-GhostKey)：GhostKey Native、profile、boot/OTA 解析与执行组件。
- [DirtyFalg-vr](https://github.com/DONGDERS/DirtyFalg-vr)：DirtyFrag VR 及探针处理上游；其 README 将代码来源追溯至 [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag)，并说明其基于 [DFRoot](https://github.com/diabl0w/DFRoot) 的引擎。
- [DFRoot](https://github.com/diabl0w/DFRoot)：DirtyFrag 上游引擎来源。
- [KSuRoot](https://github.com/hmascs/KSuRoot/)：APK 内置载荷来源。
- [Shizuku](https://github.com/RikkaApps/Shizuku)：Stellar 兼容层中的原始 AIDL/组件来源。
- [ExtractKit](https://github.com/Subtle-profound/ExtractKit)：CVE-2026-98260 第二实现，MIT 部分分域进入 GhostKey。
- [ExtractKit-99491](https://github.com/Subtle-profound/ExtractKit-99491)：GPL-2.0 部分分域进入 UHIDRoot；档案数据按出处单独声明。
- UHIDRoot 路线来源：[Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491)、[ChaYeWuu/prague-CVE-2026-99491](https://github.com/ChaYeWuu/prague-CVE-2026-99491)、[aapplle/uhidroot](https://github.com/aapplle/uhidroot)。

第三方来源、改动范围和许可证边界见 [NOTICE.md](NOTICE.md)、[LICENSE_REVIEW.md](LICENSE_REVIEW.md)、[LICENSES](LICENSES/) 与各 `UPSTREAM_*.md` 文件。GhostKey 上游没有发布正式许可证；本仓库按单独取得的源码再分发授权包含该组件，不将它改标为 MPL-2.0，也不据此推定下游获得超出上游授权范围的使用权。

## 启动与服务边界

本公开源码不含月虹私有服务器协议、启动版本/频道门禁、构建自证、成功上报与 ROM V2 运营接口，也不含任何运营域名、密钥或 `server.properties` 配置。启动后按权限状态直接进入工作台。载荷/OTA 下载走公开 HTTPS 地址并由 SHA-256 校验；上游 GhostLock/GhostKey 保留的 ROM 自动路由需要构建者自行接入公开服务，未接入时该路由优雅失败，不影响内置 profile、本地 boot 与手动 OTA 链接。不要将签名属性或密钥库提交到仓库。

UHIDRoot 源码构建将单一 Native 后端包装为 AES-256-GCM 密钥分片资产，禁止明文 `libuhidroot.so` 和旧 `uhidroot.b64` 进入新构建 APK。该包装用于防直接明文读取，不是真正对外保密私钥；密钥材料仍随 APK 分发。源码构建产物与既有正式成品不得混同，发布以实际成品校验为准。

## 构建

需要 JDK 21、Android SDK Platform 37、Build Tools 36、Android NDK `29.0.13113456`（或设置 `ANDROID_NDK_HOME`）、Rust `aarch64-linux-android` target 和 CMake 3.22.1+。

Windows 中文路径下使用工程脚本：

```powershell
.\tools\build_android.ps1 -Variant Debug
.\tools\build_android.ps1 -Variant Release
```

Release 构建使用构建者本机自行创建的 `keystore.properties` 和密钥库；它们不随源码提供。输出位于 `out/apk` 和 `out/mapping`，版本号从根工程 `build.gradle` 读取。公开仓库不附带正式发行登记材料、发行签名配置或私有正式构建入口。

## 安全与许可

本软件包含本地提权与内核模块加载组件，风险由使用者自行评估。只对自有或明确获授权设备测试。不要将本仓库的 MPL-2.0 根许可证误认为覆盖所有第三方文件：各组件按其上游许可证、文件头和单独授权分别处理；GhostKey 的许可证状态尤其见 [LICENSE_REVIEW.md](LICENSE_REVIEW.md)。
