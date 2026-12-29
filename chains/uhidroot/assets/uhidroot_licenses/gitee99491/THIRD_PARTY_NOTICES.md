# Third-party notices

## KernelSU manager artifacts

`kernelsu.ko` / `ksud` 不在本仓库中再分发；它们由设备上已安装的 KernelSU 系
管理器在运行时提供（默认 `me.weishu.kernelsu`，另支持 KernelSU Next、BakaSU、
SukiSU Nova/Ultra、FinaSU、7kimisu），许可为 GPL-3.0。
`vendor/ksu_boot.c` 只调用这些设备侧构件，不携带其二进制。
