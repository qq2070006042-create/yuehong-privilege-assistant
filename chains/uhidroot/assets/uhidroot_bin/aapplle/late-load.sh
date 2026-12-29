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

# All scratch files (ksud copy, kmsg capture, status markers) stay private to
# root; the user-visible log is explicitly chmod 666 by log().
umask 077
# Per-run status markers are root-only (600) and intentionally kept after exit
# for diagnosis; any previous run's markers are cleared here at startup.
rm -f "$OUT.fakestatus-failed" "$OUT.fakestatus-unverified" "$OUT.status-prewarm-failed" "$OUT.kmsg" 2>/dev/null

# ---- cleanup: kmsg reader + temporary ksud copy + module_sig_enforce restore --
SIGF=/proc/sys/kernel/module_sig_enforce
SIGV=""
KS_TMP=""
KM=""
KM_PID=""
_CLEANED=0

# The /dev/kmsg reader is a plain background process (not a subshell), so its
# PID is the actual cat; cleanup kills and reaps it on every exit path.
stop_kmsg_reader() {
    if [ -n "$KM_PID" ]; then
        kill "$KM_PID" 2>/dev/null
        wait "$KM_PID" 2>/dev/null
        KM_PID=""
    fi
}

cleanup() {
    [ "$_CLEANED" = "1" ] && return 0
    _CLEANED=1
    stop_kmsg_reader
    [ -n "$KS_TMP" ] && rm -f "$KS_TMP" 2>/dev/null
    [ -n "$KM" ] && rm -f "$KM" 2>/dev/null
    if [ -n "$SIGV" ] && [ -e "$SIGF" ]; then
        if echo "$SIGV" > "$SIGF" 2>/dev/null && [ "$(cat "$SIGF" 2>/dev/null)" = "$SIGV" ]; then
            log "[*] module_sig_enforce restored=$SIGV"
        else
            log "[!] module_sig_enforce restore FAILED: want=$SIGV now=$(cat "$SIGF" 2>/dev/null)"
        fi
    fi
}

# ---- bounded execution (POSIX sh; no reliance on timeout(1)) ------------------
KS_PROBE_TO=10
KS_LOAD_TO=60
run_bounded() {
    _rb_to=$1; shift
    _rb_ticks=$((_rb_to * 5))
    "$@" &
    _rb_pid=$!
    _rb_i=0
    while [ "$_rb_i" -lt "$_rb_ticks" ]; do
        kill -0 "$_rb_pid" 2>/dev/null || break
        sleep 0.2 2>/dev/null || sleep 1
        _rb_i=$((_rb_i + 1))
    done
    if kill -0 "$_rb_pid" 2>/dev/null; then
        kill -TERM "$_rb_pid" 2>/dev/null
        _rb_j=0
        while [ "$_rb_j" -lt 5 ] && kill -0 "$_rb_pid" 2>/dev/null; do
            sleep 0.2 2>/dev/null || sleep 1
            _rb_j=$((_rb_j + 1))
        done
        kill -KILL "$_rb_pid" 2>/dev/null
        wait "$_rb_pid" 2>/dev/null
        return 124
    fi
    wait "$_rb_pid" 2>/dev/null
    return $?
}
# ---- 卸载 OPLUS 防 root 遥测模块（放在最前面：拿到 root 到卸载之间是唯一暴露窗口）。
# 已上锁设备实测：root_check 在提权瞬间就发一次 kevent（dmesg: "detect abnormal
# current_uid not 0 so need kill"），userspace 的 exsystemservice 随后可能杀进程/重启。
# 这里把 rmmod 提到 log/trap 之前，把窗口压到最小；失败则明确写出（后续 ksud 可能被杀）。
if [ "$(id -u)" = "0" ]; then
    # 月虹工作台设置：所有模式共用同一份 canonical 脚本（YH_SAFETY_SCRIPT，由
    # AapplleToolCommand 注入路径）。安全模式逐模块写 /data/adb/modules/<id>/disable
    # （不写 /data/adb/ksu/disable），关闭是 no-op；卸载防护/停用警告按真实状态判定。
    # 全部先于 late-load（防护模块会杀 root 进程）。保留 022 umask，避免上游 077
    # 影响安全脚本自身创建的文件权限。
    if [ -n "${YH_SAFETY_SCRIPT:-}" ] && [ -f "$YH_SAFETY_SCRIPT" ]; then
        ( umask 022; sh "$YH_SAFETY_SCRIPT" "${YH_SAFE_FLAG:-0}" "${YH_STOP_RISKDETECT:-0}" "${YH_RMMOD_GUARD:-1}" ) 2>&1 | tee -a "$OUT"
        chmod 666 "$OUT" 2>/dev/null
    else
        log "[设置] 安全设置脚本缺失（跳过，不影响提权结果）"
    fi
    for _m in oplus_secure_guard_new oplus_secure_guard; do
        [ -d "/sys/module/$_m" ] || continue
        if rmmod "$_m" 2>/dev/null; then log "[*] guard unloaded: $_m"
        else log "[!] guard 卸载失败：$_m（仍加载，ksud 可能被其杀掉）"; fi
    done
    log "[*] guard left: $(ls /sys/module 2>/dev/null | grep -c oplus_secure_guard)"
fi
# Cleanup is best-effort and must not replace the script's real hand-off
# status (a failed rm/restore must remain a log warning, not turn a successful
# late-load into rc=1).
trap '_exit_rc=$?; cleanup; exit "$_exit_rc"' EXIT
trap 'cleanup; exit 1' INT TERM HUP

log "=== $(date) ==="
log "[id] $(id 2>&1 | head -1) attr=$(cat /proc/self/attr/current 2>/dev/null) enforce=$(getenforce 2>/dev/null)"

# ---- SELinux: READ ONLY.  This script used to be a second writer of
# /sys/fs/selinux/enforce ("re-assert permissive"), which raced the tool's own
# restore: it could either fail (needs SECURITY__SETENFORCE, which a kernel-SID
# process may not have) or, worse, push the device back to permissive AFTER
# the tool had deliberately restored enforcing=1.
#
# The tool is the single writer of the policy head.  If enforce is not
# Permissive here, that is a fact to report, not something to paper over: the
# kernel-side permissive window is the tool's job and it is already open when
# a successful run reaches this script.
if [ "$(getenforce 2>/dev/null)" != "Permissive" ]; then
    log "[!] enforce=$(getenforce 2>/dev/null): tool left the policy enforcing; NOT re-asserting (single writer)"
fi
log "[*] enforce=$(getenforce 2>/dev/null) (read-only here)"

# ---- kmi, e.g. 6.6.118-android15-8-g... -> android15-6.6
REL=$(uname -r)
ANDV=$(echo "$REL" | sed -n "s/.*-android\([0-9]*\).*/\1/p")
KVER=$(echo "$REL" | sed -n "s/^\([0-9]*\.[0-9]*\).*/\1/p")
KMI="android${ANDV}-${KVER}"
log "[*] release=$REL kmi=$KMI"

# ---- panic 开关一律不碰（保持内核原值）
log "[*] panic knobs untouched (factory default)"

# ---- pick ksud: only the manager's own libksud.so or controlled root paths ----
# Never fall back to "the biggest .so in the package" (could be APatch's
# libapd.so or an unrelated JNI library, executed here as uid 0 in kernel domain),
# nor to binaries in shell-writable temp storage or APatch's daemon path.
# Package directories must match the exact package name or "<pkg>-<suffix>";
# a bare prefix glob would also match e.g. me.weishu.kernelsu.fake.
KSUD=""
KSUD_SRC=""
SRC="self"
# P4：工作台当前选择优先（YH_KSUD_PATH，由 AapplleToolCommand 从助手所选管理器注入），
# 包内固定名扫描降为兜底；管理器、路径和命令只接受助手当前选择。
if [ -n "${YH_KSUD_PATH:-}" ] && [ -f "$YH_KSUD_PATH" ]; then
    KSUD_SRC="$YH_KSUD_PATH"
    SRC="workbench"
    log "[*] ksud hint (workbench selection): $KSUD_SRC"
fi
if [ -z "$KSUD_SRC" ]; then
for d in /data/app/*/"$MGR_PKG" /data/app/*/"$MGR_PKG"-* \
         /data/app/"$MGR_PKG" /data/app/"$MGR_PKG"-*; do
    [ -d "$d" ] || continue
    for _abi in arm64-v8a arm64; do
        f="$d/lib/$_abi/libksud.so"
        [ -f "$f" ] || continue
        KSUD_SRC="$f"
        break
    done
    [ -n "$KSUD_SRC" ] && break
done
fi
if [ -n "$KSUD_SRC" ]; then
    # Always /data/local/tmp: after the module is loaded (enforcing) the shell
    # domain cannot traverse /data/adb, so exec of a temp copy there fails 127.
    # Single mktemp FILE, not a dir: after enforcing rm -f still works but rmdir
    # is denied (empty dirs leaked). 0600/0700 random name avoids predictability.
    _tbase=/data/local/tmp
    if command -v mktemp >/dev/null 2>&1; then
        KS_TMP=$(mktemp "$_tbase/uhidroot-ksud.XXXXXX" 2>/dev/null)
    fi
    if [ -z "$KS_TMP" ]; then
        KS_TMP="$_tbase/uhidroot-ksud.$$"
        ( umask 077; set -C; : > "$KS_TMP" 2>/dev/null ) || KS_TMP=""
    fi
    if [ -n "$KS_TMP" ]; then
        if cp -f "$KSUD_SRC" "$KS_TMP" 2>/dev/null && chmod 700 "$KS_TMP" 2>/dev/null; then
            KSUD="$KS_TMP"
            log "[*] ksud source: $KSUD_SRC (manager package)"
        else
            rm -f "$KS_TMP" 2>/dev/null
            KS_TMP=""
            log "[!] failed to copy manager ksud to private temp file"
        fi
    else
        log "[!] cannot create private temp file; manager ksud not copied"
    fi
fi
if [ -z "$KSUD" ]; then
    for p in /data/adb/ksu/bin/ksud /data/adb/ksud; do
        [ -x "$p" ] && { KSUD="$p"; SRC="fallback"; break; }
    done
    if [ -n "$KSUD" ]; then
        log "[!] manager ksud not usable; controlled fallback: $KSUD"
    else
        log "[!] manager ksud not usable; no controlled fallback ksud found"
    fi
fi
[ -z "$KSUD" ] && { log "[!] no ksud"; sync; exit 1; }
_VOUT=$(run_bounded "$KS_PROBE_TO" "$KSUD" --version 2>&1)
_VRC=$?
[ "$_VRC" = "124" ] && log "[!] ksud --version timed out after ${KS_PROBE_TO}s"
log "[*] ksud=$KSUD ($SRC) version=$(echo "$_VOUT" | head -1)"

# ---- signature enforcement off for the load (ExtractKit does this)
if [ -f "$SIGF" ]; then
    SIGV=$(cat "$SIGF" 2>/dev/null)
    [ "$SIGV" = "0" ] && SIGV=""
    if [ -n "$SIGV" ]; then
        if echo 0 > "$SIGF" 2>/dev/null && [ "$(cat "$SIGF" 2>/dev/null)" = "0" ]; then
            log "[*] module_sig_enforce -> 0 (was $SIGV)"
        else
            log "[!] module_sig_enforce -> 0 FAILED (now=$(cat "$SIGF" 2>/dev/null)); restore still attempted"
        fi
    fi
fi

# ---- SELinux status page: pre-warm before the module loads ------------------
# KernelSU's selinux_hide builds its fake /sys/fs/selinux/status page exactly
# once, inside module_init, and only when selinux_state.status_page already
# exists.  A miss prints "initialize_fake_status: status_page not exist" and is
# never retried for the rest of the boot (the retry path is only armed in
# non-late mode), so the detector keeps reading the real policyload while
# /sys/fs/selinux/access is faked to seqno=1 -- the SELinux "seqno split".
#
# The kernel allocates that page lazily on the first open of the status file
# (selinuxfs sel_open_handle_status -> selinux_kernel_status_page), so opening
# it here as uid 0 makes the page exist before insmod.  Cost: one read.
KM="$OUT.kmsg"
status_prewarm() {
    _st=$(cat /sys/fs/selinux/status 2>/dev/null | od -An -tu4 -v 2>/dev/null | tr -s ' \n' ' ')
    set -- $_st
    if [ "${1:-}" != "1" ]; then
        log "[!] status prewarm failed: status page unreadable or unexpected version (raw words: ${_st:-<empty>})"
        return 1
    fi
    log "[+] status page ready: version=${1} raw_words=[${_st}] (u32 words; field semantics not asserted)"
    return 0
}

# The verdict is taken from a background /dev/kmsg reader started before the
# load: module_init runs while the window is still permissive, so the reader can
# see the line; dmesg is usually denied again once enforcing is back.
fake_status_verdict() {
    _v=""
    if [ -s "$KM" ]; then
        _v=$(grep -a -o 'initialize_fake_status.*' "$KM" 2>/dev/null | tail -1)
    fi
    if [ -z "$_v" ]; then
        _v=$(dmesg 2>/dev/null | grep -a -o 'initialize_fake_status.*' | tail -1)
    fi
    case "$_v" in
        *"initialized: sequence="*)
            log "[+] ksu fake status page: ok ($_v)"
            rm -f "$OUT.fakestatus-failed" "$OUT.fakestatus-unverified" 2>/dev/null
            return 0;;
        *"status_page not exist"*)
            log "[!] ksu fake status page: MISSING -- duckdetector will report SELinux"
            log "[!]   real policyload vs faked access seqno=1; reboot and retry"
            : > "$OUT.fakestatus-failed" 2>/dev/null
            chmod 600 "$OUT.fakestatus-failed" 2>/dev/null
            return 1;;
        *)
            log "[?] ksu fake status page: unverified (no kernel message captured)"
            : > "$OUT.fakestatus-unverified" 2>/dev/null
            chmod 600 "$OUT.fakestatus-unverified" 2>/dev/null
            return 2;;
    esac
}

if grep -q "^kernelsu " /proc/modules 2>/dev/null; then
    log "[*] kernelsu already loaded (package name is fixed at load time; reboot to change)"
    log "[*] fake status page is fixed for this boot; run 'dmesg | grep initialize_fake_status' to check it"
else
    if ! status_prewarm; then
        log "[!] status prewarm FAILED: continuing load WITHOUT a confirmed status page"
        log "[!]   RISK: KSU selinux_hide may print 'status_page not exist' and never retry;"
        log "[!]   duckdetector may then see real policyload vs faked access seqno=1 (seqno split)"
        log "[!]   marker: $OUT.status-prewarm-failed"
        : > "$OUT.status-prewarm-failed" 2>/dev/null
        chmod 600 "$OUT.status-prewarm-failed" 2>/dev/null
    fi
    : > "$KM" 2>/dev/null
    chmod 600 "$KM" 2>/dev/null
    cat /dev/kmsg > "$KM" 2>/dev/null &
    KM_PID=$!
    CAP_KMI=0; CAP_AS=0; CAP_PN=0
    H=$(run_bounded "$KS_PROBE_TO" "$KSUD" late-load --help 2>&1)
    _HRC=$?
    [ "$_HRC" = "124" ] && log "[!] ksud late-load --help timed out after ${KS_PROBE_TO}s"
    echo "$H" | grep -q -- "--kmi" && CAP_KMI=1
    echo "$H" | grep -q -- "--allow-shell" && CAP_AS=1
    echo "$H" | grep -q -- "--package-name" && CAP_PN=1
    log "[*] caps kmi=$CAP_KMI allow_shell=$CAP_AS package_name=$CAP_PN"
    try_load() {
        log "[*] late-load $*"
        run_bounded "$KS_LOAD_TO" "$KSUD" late-load "$@" >>"$OUT" 2>&1
        rc=$?
        [ "$rc" = "124" ] && log "[!] late-load timed out after ${KS_LOAD_TO}s"
        i=0
        while [ $i -lt 6 ]; do
            grep -q "^kernelsu " /proc/modules && break
            i=$((i+1)); sleep 0.3
        done
        if grep -q "^kernelsu " /proc/modules; then log "[+] loaded rc=$rc"; : > "$OUT.manager-started" 2>/dev/null; return 0; fi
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
    sleep 1                       # ksud enables selinux_hide shortly after module_init
    stop_kmsg_reader
    if [ "$OK" = 1 ]; then
        # This is a diagnostic verdict, not the hand-off verdict.  Keep the
        # call in an `if` condition so a caller that enables errexit does not
        # abort the whole root shell on the expected 1/2 warning returns.
        if fake_status_verdict; then
            _FSR=0
        else
            _FSR=$?
        fi
        case "$_FSR" in
            0) log "[*] fake-status verdict: ok";;
            1) log "[!] fake-status verdict: MISSING (marker $OUT.fakestatus-failed)";;
            *) log "[?] fake-status verdict: unverified (marker $OUT.fakestatus-unverified)";;
        esac
    else
        log "[!] module not loaded; fake-status verdict skipped"
    fi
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
# 杀 holder 之前必须确认 outq 已经 disarm：holder 持有 anchor/pad fd，outq[0] 若仍指向
# 内核对象，关闭 fd 会让 uhid_char_release() 对它 kfree()（实测导致 panic）。
# tool 在 disarm 成功时打印 "[+] outq disarmed"；没有这行说明 disarm 没跑到或失败了，
# 此时 holder 必须留着占住槽位，等重启回收。
_disarmed=0
# 判据不能用 tool.log：plog() 以 O_APPEND 打开且从不截断，上一个 boot 成功运行
# 留下的 "outq disarmed" 会永久留在文件里，于是任何"exec 了 shell 但没走到
# disarm"的路径都会被历史记录放行。改用每次运行唯一的标记文件：tool 在启动时
# 删除它，只有 disarm 真正成功才重新写出来。
_DISARM_MARK="$(dirname "$OUT")/DISARMED"
if [ -f "$_DISARM_MARK" ]; then
    _disarmed=1
fi
if [ "$_disarmed" != 1 ]; then
    log "[!] 不杀 holder（disarmed=$_disarmed）：重启后回收"
    log "[*] holders now: $(pidof tool 2>/dev/null)"
else
    _h=""
    # 精确判定：tool 在 fork holder 后写 workdir/HOLDER（PID）。starttime 判据会因
    # fork 早于 shell 2 jiffies 把本次 holder 当“历史”跳过（实测 starttime 9566 < 9568）。
    # 只认 HOLDER 里的 PID；没有该文件就一只都不杀（fail-safe，重启回收）。
    _hpid=$(cat "$(dirname "$OUT")/HOLDER" 2>/dev/null | tr -d ' \n')
    case "$_hpid" in ''|*[!0-9]*) _hpid="";; esac
    if [ -z "$_hpid" ]; then
        log "[!] 无 HOLDER pid 标记：无法证明是本次 holder，不杀（重启后回收）"
    else
        for _q in $(pidof tool 2>/dev/null); do
            [ "$(readlink /proc/$_q/exe 2>/dev/null)" = "$_SELFDIR/tool" ] || continue
            if [ "$_q" = "$_hpid" ]; then
                _h="$_h $_q"
            else
                log "[!] 跳过历史 holder $_q（非本次运行，HOLDER=$_hpid，不杀）"
            fi
        done
        for _p in $_h; do
            case " $_ancestors " in
                *" $_p "*) continue ;;
            esac
            kill -9 "$_p" 2>/dev/null && log "[*] killed holder $_p"
        done
    fi
    log "[*] holders now: $(pidof tool 2>/dev/null)"
fi

log "[+] modules=$(grep -c "^kernelsu " /proc/modules 2>/dev/null) enforce=$(getenforce 2>/dev/null) panic_on_oops=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)"
if [ -z "$(ls /system/bin/su 2>/dev/null)" ]; then
    log "[*] su 尚未生成：App 会自动拉起 root 管理器，等它装好 su 后再执行后续步骤。"
    log "    （手动跑本脚本时才需要自己打开一次管理器）"
fi
log "[+] su=$(ls -l /system/bin/su 2>/dev/null | head -1)"
sync
exit 0
