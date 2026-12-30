#!/bin/bash
# gmwaf :: deploy/smoke_live.sh  线上站点可用性检查（安装/升级后执行）
# 用法：bash smoke_live.sh            与安装前基线比对（基线文件：$GMWAF_BASE/backup/baseline_before.txt）
#       bash smoke_live.sh capture    只输出各站点当前状态（安装前生成基线用）
#       bash smoke_live.sh <文件>     与指定基线文件比对
# 对每个站点域名从本机发起 HTTPS/HTTP 请求，期望与安装前基线一致。
# 来源 IP 为本机（在白名单内），仅用于确认"站点仍可访问"；拦截验证由 precheck.sh 在临时实例完成。
# 没有宝塔站点目录（非宝塔环境）时没有可比对的站点，直接通过。
set -uo pipefail
DST_DIR=$(cd "$(dirname "$0")" && pwd)
. "$DST_DIR/common.sh"
VHOST=$PANEL_VHOST_DIR
MODE=compare
BASELINE=${GMWAF_BASE}/backup/baseline_before.txt
if [ "${1:-}" = "capture" ]; then MODE=capture; elif [ -n "${1:-}" ]; then BASELINE=$1; fi
fail=0

if [ ! -d "$VHOST" ]; then
  echo "[smoke-live] 未发现站点配置目录 $VHOST，跳过站点可用性检查"
  exit 0
fi

# 对一个域名取 https / http 的状态码
probe() {
  local d=$1
  local h p
  h=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' --resolve "$d:443:127.0.0.1" "https://$d/" 2>/dev/null || echo ERR)
  p=$(curl -s  -o /dev/null -m 10 -w '%{http_code}' --resolve "$d:80:127.0.0.1"  "http://$d/"  2>/dev/null || echo ERR)
  echo "$h $p"
}

if [ "$MODE" = "capture" ]; then
  for f in "$VHOST"/*.conf; do
    [ -f "$f" ] || continue
    n=$(basename "$f" .conf); case "$n" in 0.*|phpfpm_status) continue ;; esac
    for d in $(grep -hoE '^\s*server_name[^;]+' "$f" | sed -E 's/^\s*server_name//' | tr -s ' \t' '\n' | grep -vE '^\s*$'); do
      set -- $(probe "$d")
      echo "$n $d https=$1 http=$2"
    done
  done
  exit 0
fi

echo "[smoke-live] 站点可用性（基线: $BASELINE）："
for f in "$VHOST"/*.conf; do
  [ -f "$f" ] || continue
  n=$(basename "$f" .conf); case "$n" in 0.*|phpfpm_status) continue ;; esac
  for d in $(grep -hoE '^\s*server_name[^;]+' "$f" | sed -E 's/^\s*server_name//' | tr -s ' \t' '\n' | grep -vE '^\s*$'); do
    set -- $(probe "$d")
    h=$1; p=$2
    exp=$(awk -v d="$d" '$2==d{print $3}' "$BASELINE" 2>/dev/null | head -1); exp=${exp#https=}
    if [ -n "$exp" ] && [ "$exp" != "$h" ]; then
      echo "  WARN $n $d https=$h http=$p (基线 https=$exp)"; fail=1
    else
      echo "  ok   $n $d https=$h http=$p"
    fi
  done
done
if [ "$fail" -eq 0 ]; then echo "[smoke-live] 通过"; else echo "[smoke-live] 存在与基线不一致的站点，请人工复核"; fi
exit $fail
