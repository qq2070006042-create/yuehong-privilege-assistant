#!/system/bin/sh
# 月虹工作台安全设置 —— 所有提权模式共用的唯一实现。
# 用法: sh yh_safety.sh <安全模式 0|1> <停用安全警告 0|1> <卸载内核安全防护 0|1>
# 必须以 uid=0 在 KernelSU 激活之前执行；尽力而为，恒 exit 0，不改变提权判定。
#
# 安全模式：逐模块写 /data/adb/modules/<id>/disable（与管理器模块开关同一机制），
#   下次模块加载（重启）生效；不写 /data/adb/ksu/disable；关闭是 no-op，绝不删除旗标。
# 停用安全警告：stop riskdetect，并用 init.svc.riskdetect 真实状态判定成败。
# 卸载内核安全防护：rmmod oplus_secure_guard*，按卸载后 /sys/module 状态判定成败。
#
# 设置 YH_SAFETY_RES=<path> 时额外写机器可读结果（0=成功）：
#   flag:<0|1> / safe_count:<N> / guard:<0|1> / risk:<0|1> / done

SAFE=${1:-0}
STOP=${2:-0}
RMMOD=${3:-0}
RES=${YH_SAFETY_RES:-}

GP=/system/bin/getprop
[ -x "$GP" ] || GP=getprop
STP=/system/bin/stop
[ -x "$STP" ] || STP=stop
RM=/system/bin/rmmod
[ -x "$RM" ] || RM=rmmod

res() { [ -n "$RES" ] && echo "$*" >> "$RES" 2>/dev/null; }
if [ -n "$RES" ]; then : > "$RES" 2>/dev/null; fi

# ---- 1. 安全模式（先写旗标：后续 rmmod 可能杀掉 root 进程）----
FLAG=1
COUNT=0
FAIL=0
if [ "$SAFE" = "1" ]; then
  FLAG=0
  if [ -d /data/adb/modules ]; then
    for d in /data/adb/modules/*; do
      [ -d "$d" ] || continue
      if touch "$d/disable" 2>/dev/null && [ -f "$d/disable" ]; then
        COUNT=$((COUNT + 1))
      else
        FAIL=$((FAIL + 1))
        FLAG=1
      fi
    done
  fi
  if [ "$FAIL" -gt 0 ]; then
    echo "[设置] 安全模式：已标记 $COUNT 个模块禁用，$FAIL 个写入失败（重启后生效）"
  elif [ "$COUNT" -gt 0 ]; then
    echo "[设置] 安全模式：已标记 $COUNT 个模块禁用（重启后生效）"
  else
    echo "[设置] 安全模式：无已安装模块（无需禁用）"
  fi
fi
res "flag:$FLAG"
res "safe_count:$COUNT"

# ---- 2. 卸载内核安全防护（按卸载后状态判定，未加载视为成功）----
GUARD=1
if [ "$RMMOD" = "1" ]; then
  LEFT=0
  for m in oplus_secure_guard_new oplus_secure_guard; do
    [ -d "/sys/module/$m" ] || continue
    "$RM" "$m" 2>/dev/null
    [ -d "/sys/module/$m" ] && LEFT=$((LEFT + 1))
  done
  if [ "$LEFT" -eq 0 ]; then
    GUARD=0
    echo "[设置] 卸载内核安全防护 完成（未加载或已卸载）"
  else
    echo "[设置] 卸载内核安全防护 失败（$LEFT 个防护模块仍加载）"
  fi
fi
res "guard:$GUARD"

# ---- 3. 停用安全警告（真实状态判定，无服务/已停止视为成功）----
RISK=1
if [ "$STOP" = "1" ]; then
  S=$("$GP" init.svc.riskdetect 2>/dev/null)
  if [ -z "$S" ]; then
    RISK=0
    echo "[设置] 停用安全警告 完成（无 riskdetect 服务）"
  elif [ "$S" = "stopped" ]; then
    RISK=0
    echo "[设置] 停用安全警告 完成（已处于停止状态）"
  else
    "$STP" riskdetect 2>/dev/null
    S=$("$GP" init.svc.riskdetect 2>/dev/null)
    if [ "$S" = "stopped" ]; then
      RISK=0
      echo "[设置] 停用安全警告 完成（已停止）"
    else
      echo "[设置] 停用安全警告 失败（服务状态=${S:-unknown}）"
    fi
  fi
fi
res "risk:$RISK"
res "done"
exit 0
