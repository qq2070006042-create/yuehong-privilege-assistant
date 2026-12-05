// ICve98260UserService.aidl
package com.GhostKey.app.shizuku;

import com.GhostKey.app.shizuku.ICve98260Callback;

interface ICve98260UserService {
    void executeExploit(in byte[] profileBlob, String managerPackage, String managerKsudPath,
                        in ICve98260Callback callback);
    // ExtractKit ekcore 第二实现（CVE-2026-98260，MIT）：cfgBlob = EXKCFG01 device.cfg，
    // managerKsudPath 传所选管理器包内原始路径（stage 脚本拒绝包外 hint）。
    void executeEkcore(in byte[] cfgBlob, String managerPackage, String managerKsudPath,
                       in ICve98260Callback callback);
    String getKernelRelease();
    boolean isShizukuReady();
    void destroy();
}
