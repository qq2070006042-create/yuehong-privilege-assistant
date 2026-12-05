#!/system/bin/sh
# KSU handover, modelled on ExtractKit-99491 payload/src/ksu_stage.sh (7.12 real-device log)
# and ghostlock-app/src/core/attack/ops.cpp.  Runs as uid 0 in the KERNEL domain.
OUT=${OUT:-/data/local/tmp/cve99491/late-load.txt}
MGR_PKG=${MGR_PKG:-me.weishu.kernelsu}

# The log directory must exist before the first redirection: on a clean device
# mksh aborts a command whose stdout cannot be opened, which used to make
# "ksud late-load" silently never start.
mkdir -p "$(dirname "$OUT")" 2>/dev/null
rm -f "$OUT" 2>/dev/null; touch "$OUT" 2>/dev/null; chmod 666 "$OUT" 2>/dev/null
log() { echo "$*" 2>/dev/null | tee -a "$OUT"; chmod 666 "$OUT" 2>/dev/null; }

# ---- cleanup: temporary ksud copy + module_sig_enforce restore -----------------
SIGF=/proc/sys/kernel/module_sig_enforce
SIGV=""
KS_TMP=""
cleanup() {
    [ -n "$KS_TMP" ] && rm -f "$KS_TMP" 2>/dev/null
    if [ -n "$SIGV" ] && [ -e "$SIGF" ]; then
        echo "$SIGV" > "$SIGF" 2>/dev/null
        log "[*] module_sig_enforce restored=$SIGV"
    fi
}
# ---- 卸载 OPLUS 防 root 遥测模块（放在最前面：拿到 root 到卸载之间是唯一暴露窗口）。
# 已上锁设备实测：root_check 在提权瞬间就发一次 kevent（dmesg: "detect abnormal
# current_uid not 0 so need kill"），userspace 的 exsystemservice 随后可能杀进程/重启。
# 这里把 rmmod 提到 log/trap 之前，把窗口压到最小；失败则明确写出（后续 ksud 可能被杀）。
if [ "$(id -u)" = "0" ]; then
    for _m in oplus_secure_guard_new oplus_secure_guard; do
        [ -d "/sys/module/$_m" ] || continue
        if rmmod "$_m" 2>/dev/null; then log "[*] guard unloaded: $_m"
        else log "[!] guard 卸载失败：$_m（仍加载，ksud 可能被其杀掉）"; fi
    done
    log "[*] guard left: $(ls /sys/module 2>/dev/null | grep -c oplus_secure_guard)"
fi
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM HUP

log "=== $(date) ==="
log "[id] $(id 2>&1 | head -1) attr=$(cat /proc/self/attr/current 2>/dev/null) enforce=$(getenforce 2>/dev/null)"

# ---- stay permissive: the exploit restores the bitfield "initialized" bit
# through a kernel write, so re-assert enforcing=0 through selinuxfs here.
if [ "$(getenforce 2>/dev/null)" != "Permissive" ]; then
    echo 0 > /sys/fs/selinux/enforce 2>/dev/null && log "[*] re-assert permissive (selinuxfs)"
fi
log "[*] enforce=$(getenforce 2>/dev/null)"

# ---- kmi, e.g. 6.6.118-android15-8-g... -> android15-6.6
REL=$(uname -r)
ANDV=$(echo "$REL" | sed -n "s/.*-android\([0-9]*\).*/\1/p")
KVER=$(echo "$REL" | sed -n "s/^\([0-9]*\.[0-9]*\).*/\1/p")
KMI="android${ANDV}-${KVER}"
log "[*] release=$REL kmi=$KMI"

# ---- panic 开关一律不碰（保持内核原值）
log "[*] panic knobs untouched (factory default)"

# ---- pick ksud: only the manager's own libksud.so is ever executed ------------
# Never fall back to "the biggest .so in the package": that could be APatch's
# libapd.so or an unrelated JNI library, executed here as uid 0 in kernel domain.
KSUD=""
KSUD_SRC=""
SRC="self"
for d in /data/app/*/"$MGR_PKG"*/lib/arm64-v8a /data/app/*/"$MGR_PKG"*/lib/arm64 \
         /data/app/"$MGR_PKG"*/lib/arm64-v8a /data/app/"$MGR_PKG"*/lib/arm64; do
    [ -d "$d" ] || continue
    f="$d/libksud.so"
    [ -f "$f" ] || continue
    KSUD_SRC="$f"
    break
done
if [ -n "$KSUD_SRC" ]; then
    KS_TMP=/data/local/tmp/ksud.$$
    cp -f "$KSUD_SRC" "$KS_TMP" 2>/dev/null && chmod 755 "$KS_TMP" 2>/dev/null && KSUD="$KS_TMP"
    log "[*] ksud source: $KSUD_SRC (manager package)"
fi
if [ -z "$KSUD" ]; then
    for p in /data/adb/ksu/bin/ksud /data/adb/ksud /data/local/tmp/ksud /data/adb/apd; do
        [ -x "$p" ] && { KSUD="$p"; SRC="fallback"; break; }
    done
    log "[!] manager ksud not usable; fallback: $KSUD"
fi
[ -z "$KSUD" ] && { log "[!] no ksud"; sync; exit 1; }
log "[*] ksud=$KSUD ($SRC) version=$("$KSUD" --version 2>&1 | head -1)"

# ---- signature enforcement off for the load (ExtractKit does this)
if [ -f "$SIGF" ]; then
    SIGV=$(cat "$SIGF" 2>/dev/null)
    [ "$SIGV" = "0" ] && SIGV=""
    [ -n "$SIGV" ] && echo 0 > "$SIGF" 2>/dev/null && log "[*] module_sig_enforce -> 0"
fi

if grep -q "^kernelsu " /proc/modules 2>/dev/null; then
    log "[*] kernelsu already loaded (package name is fixed at load time; reboot to change)"
else
    CAP_KMI=0; CAP_AS=0; CAP_PN=0
    H=$("$KSUD" late-load --help 2>&1)
    echo "$H" | grep -q -- "--kmi" && CAP_KMI=1
    echo "$H" | grep -q -- "--allow-shell" && CAP_AS=1
    echo "$H" | grep -q -- "--package-name" && CAP_PN=1
    log "[*] caps kmi=$CAP_KMI allow_shell=$CAP_AS package_name=$CAP_PN"
    try_load() {
        log "[*] late-load $*"
        "$KSUD" late-load "$@" >>"$OUT" 2>&1
        rc=$?
        i=0
        while [ $i -lt 6 ]; do
            grep -q "^kernelsu " /proc/modules && break
            i=$((i+1)); sleep 0.3
        done
        if grep -q "^kernelsu " /proc/modules; then log "[+] loaded rc=$rc"; return 0; fi
        log "[-] not loaded rc=$rc"; return 1
    }
    OK=0
    # VERIFIED ORDER (OnePlus 13 / 6.6.118 / ksud 3.3.1).
    # Plain "--allow-shell --package-name" is the one that works.  Passing --kmi
    # explicitly produced a malformed load state: the manager hung on its splash
    # screen and a later userspace reboot took the display HAL chain down.
    # No positional argument is accepted at all ("unexpected argument 'auto'").
    if [ $OK = 0 ] && [ $CAP_AS = 1 ] && [ $CAP_PN = 1 ]; then
        try_load --allow-shell --package-name "$MGR_PKG" && OK=1
    fi
    if [ $OK = 0 ] && [ $CAP_AS = 1 ]; then
        try_load --allow-shell && OK=1
    fi
    if [ $OK = 0 ]; then try_load && OK=1; fi
    log "[*] ladder ok=$OK"
fi

# module_sig_enforce is restored by the EXIT trap (also on early failure).

# ---- 结束后清理驻留进程（固定行为，不做开关）
# Never kill this script or any of its ancestors (the tool process that
# spawned us): doing so makes tool exit 137 and the app reports a bogus
# failure for a successful handover.
_ancestors=" "   # 前后各留一个空格，供 case *" <pid> "* 匹配
_p=$$
while [ "$_p" -gt 1 ]; do
    _p=$(sed -n 's/^PPid:[[:space:]]*//p' /proc/$_p/status 2>/dev/null)
    [ -n "$_p" ] || break
    _ancestors="$_ancestors $_p"
done
_SELFDIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
# 只清理"本次运行启动"的 holder：用 /proc/<pid>/stat 第 22 列（starttime，单位 jiffies）
# 与本 shell 的 starttime 比较。历史上 abort_armed_and_park 留下的 PARKED holder 仍在
# 内核侧占着被引用的槽位，杀它等于踩悬空指针；此前仅靠 rm -f 让 exe 变 "(deleted)" 才没命中，
# 属于未声明的副作用，这里改为显式判定。
_self_start=$(awk '{print $22}' /proc/$$/stat 2>/dev/null)
log "[*] self_start=$_self_start（本次运行 holder 判定基线）"
_h=""
for _q in $(pidof tool 2>/dev/null); do
    [ "$(readlink /proc/$_q/exe 2>/dev/null)" = "$_SELFDIR/tool" ] || continue
    _q_start=$(awk '{print $22}' /proc/$_q/stat 2>/dev/null)
    if [ -n "$_self_start" ] && [ -n "$_q_start" ] && [ "$_q_start" -lt "$_self_start" ]; then
        log "[!] 跳过历史 holder $_q（非本次运行启动，不杀）"
        continue
    fi
    _h="$_h $_q"
done
for _p in $_h; do
    case " $_ancestors " in
        *" $_p "*) continue ;;
    esac
    kill -9 "$_p" 2>/dev/null && log "[*] killed holder $_p"
done
log "[*] holders now: $(pidof tool 2>/dev/null)"

log "[+] modules=$(grep -c "^kernelsu " /proc/modules 2>/dev/null) enforce=$(getenforce 2>/dev/null) panic_on_oops=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)"
if [ -z "$(ls /system/bin/su 2>/dev/null)" ]; then
    log "[*] su 尚未生成：App 会自动拉起 root 管理器，等它装好 su 后再执行后续步骤。"
    log "    （手动跑本脚本时才需要自己打开一次管理器）"
fi
log "[+] su=$(ls -l /system/bin/su 2>/dev/null | head -1)"
sync
