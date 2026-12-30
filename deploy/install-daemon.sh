#!/bin/bash
# gmwaf :: deploy/install-daemon.sh  安装/升级守护进程 gmwafd（systemd）
# 用法：bash install-daemon.sh [--no-start]
set -euo pipefail
DST_DIR=$(cd "$(dirname "$0")" && pwd)
. "$DST_DIR/common.sh"
BASE=$GMWAF_BASE
BIN=$BASE/bin/gmwafd
DO_START=1
for a in "$@"; do case "$a" in --no-start) DO_START=0 ;; esac; done
log() { echo -e "[gmwaf] $*"; }

[ "$(id -u)" -eq 0 ] || { echo "请以 root 运行" >&2; exit 1; }
detect_nginx
# 新上传的二进制先放在 gmwafd.new（或按架构命名的 gmwafd_linux_<arch>），运行中的进程不能被直接覆盖：
# 旧文件改名为 gmwafd.old（重启成功后删除），新文件就位；新进程起不来时换回旧文件再启动，不影响防护
ARCH=$(host_arch)
SWAPPED=0
if [ -f "$BIN.new" ]; then
  if [ -f "$BIN" ]; then mv -f "$BIN" "$BIN.old"; SWAPPED=1; fi
  chmod 755 "$BIN.new"; mv -f "$BIN.new" "$BIN"; log "已更新 gmwafd 二进制"
elif [ ! -f "$BIN" ] && [ -f "$BASE/bin/gmwafd_linux_$ARCH" ]; then
  cp "$BASE/bin/gmwafd_linux_$ARCH" "$BIN"; chmod 755 "$BIN"; log "已安装 gmwafd（$ARCH）"
fi
[ -f "$BIN" ] || { echo "未找到 $BIN，请先上传 gmwafd 二进制" >&2; exit 1; }
chmod 755 "$BIN"
mkdir -p "$BASE/conf" "$BASE/data" "$BASE/logs/events" "$BASE/run" "$BASE/rules-orig"

# 守护进程配置（首次生成随机 token）
if [ ! -f "$BASE/conf/daemon.json" ]; then
  TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  cat > "$BASE/conf/daemon.json" <<EOF
{
  "listen": "127.0.0.1:6886",
  "token": "$TOKEN",
  "base": "$BASE",
  "nginx_conf": "${NGINX_CONF:-/etc/nginx/nginx.conf}",
  "vhost_dir": "$PANEL_VHOST_DIR",
  "wwwlogs": "/www/wwwlogs"
}
EOF
  chmod 600 "$BASE/conf/daemon.json"
  log "已生成守护进程配置 conf/daemon.json"
fi

# systemd 单元（模板里的安装目录按实际 BASE 渲染，支持自定义安装目录）
if [ -f "$DST_DIR/gmwafd.service" ]; then
  sed "s#/www/server/gmwaf#$BASE#g" "$DST_DIR/gmwafd.service" > /etc/systemd/system/gmwafd.service
  chmod 644 /etc/systemd/system/gmwafd.service
  systemctl daemon-reload
fi

if [ "$DO_START" -eq 1 ]; then
  systemctl enable gmwafd.service >/dev/null 2>&1 || true
  # restart 失败（如启动超时）不能让 set -e 直接退出，交给下面的分支判断并尝试换回旧版本
  systemctl restart gmwafd.service || true
  sleep 1.5
  if systemctl is-active --quiet gmwafd.service; then
    rm -f "$BIN.old"
    log "gmwafd 已启动（$(systemctl is-active gmwafd.service)），监听 $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["listen"])' "$BASE/conf/daemon.json")"
  elif [ "$SWAPPED" -eq 1 ] && [ -f "$BIN.old" ]; then
    log "新版本 gmwafd 启动失败，换回升级前的版本"
    journalctl -u gmwafd.service -n 10 --no-pager 2>/dev/null | tail -10
    rm -f "$BIN"; mv -f "$BIN.old" "$BIN"; systemctl restart gmwafd.service || true; sleep 1.5
    if systemctl is-active --quiet gmwafd.service; then log "已用升级前的 gmwafd 重新启动"; else log "gmwafd 仍无法启动，请检查 journalctl -u gmwafd"; fi
    exit 1
  else
    log "gmwafd 启动失败："; journalctl -u gmwafd.service -n 20 --no-pager 2>/dev/null | tail -20
    exit 1
  fi
else
  rm -f "$BIN.old"
  log "已安装 gmwafd.service（未启动）"
fi
