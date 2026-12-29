// ICve98260UserService.aidl
package com.GhostKey.app.shizuku;

import com.GhostKey.app.shizuku.ICve98260Callback;

interface ICve98260UserService {
    // safetyMask: bit0 rescue-flag, bit1 stop-riskdetect, bit2 rmmod-guard.
    void executeExploit(in byte[] profileBlob, String managerPackage, String managerKsudPath,
                        int safetyMask, in ICve98260Callback callback);
    // ExtractKit ekcore 第二实现（CVE-2026-98260，MIT）：cfgBlob = EXKCFG01 device.cfg，
    // managerKsudPath 传所选管理器包内原始路径（stage 脚本拒绝包外 hint）。
    void executeEkcore(in byte[] cfgBlob, String managerPackage, String managerKsudPath,
                       int safetyMask, in ICve98260Callback callback);
    // TimerRoot independent Native backend. The conf text is staged verbatim
    // and consumed by libtimerroot.so; it does not share libcve98260.so.
    void executeTimerRoot(in byte[] confText, String managerPackage, String managerKsudPath,
                          int safetyMask, in ICve98260Callback callback);
    String getKernelRelease();
    boolean isShizukuReady();
    void destroy();
}
