#!/bin/bash
# gmwaf :: deploy/common.sh  安装脚本公用函数（被 install.sh / uninstall.sh / precheck.sh / smoke_live.sh 引用）
#
# 环境变量（一般无需设置，自动检测）：
#   GMWAF_BASE        安装目录，默认 /www/server/gmwaf
#   GMWAF_NGINX       nginx 可执行文件
#   GMWAF_NGINX_CONF  nginx 主配置文件
#   GMWAF_WEB_USER    nginx worker 运行用户（日志目录归属）

GMWAF_BASE=${GMWAF_BASE:-/www/server/gmwaf}
# 宝塔面板的站点配置目录；不存在（非宝塔环境）时站点基线检查与站点自动发现不生效
PANEL_VHOST_DIR=/www/server/panel/vhost/nginx

log() { echo -e "[gmwaf] $*"; }
die() { echo -e "[gmwaf] 错误: $*" >&2; exit 1; }

# 定位 nginx 可执行文件、主配置和运行用户
# 注意：调用方带有 set -e -o pipefail，管道里任何一步"无匹配"（grep 返回 1）都会让整条赋值被判定失败而静默退出，
# 所以这里的每条管道都以 "|| true" 结尾，用变量值本身判断结果。
detect_nginx() {
  if [ -n "${GMWAF_NGINX:-}" ] && [ -x "$GMWAF_NGINX" ]; then
    NGINX=$GMWAF_NGINX
  elif [ -x /www/server/nginx/sbin/nginx ]; then
    NGINX=/www/server/nginx/sbin/nginx
  elif command -v nginx >/dev/null 2>&1; then
    NGINX=$(command -v nginx)
  elif [ -x /usr/sbin/nginx ]; then
    NGINX=/usr/sbin/nginx
  else
    NGINX=""
  fi
  NGINX_CONF=${GMWAF_NGINX_CONF:-}
  if [ -z "$NGINX_CONF" ] && [ -n "$NGINX" ]; then
    local v
    v=$("$NGINX" -V 2>&1 || true)
    # 宝塔 Nginx 的编译参数没有 --conf-path，配置在 <prefix>/conf/nginx.conf
    NGINX_CONF=$(printf '%s' "$v" | grep -oE -- '--conf-path=[^ ]+' | head -1 | cut -d= -f2- || true)
    if [ ! -f "$NGINX_CONF" ]; then
      local pfx
      pfx=$(printf '%s' "$v" | grep -oE -- '--prefix=[^ ]+' | head -1 | cut -d= -f2- || true)
      [ -n "$pfx" ] && NGINX_CONF="$pfx/conf/nginx.conf" || true
    fi
    [ -f "$NGINX_CONF" ] || NGINX_CONF=/etc/nginx/nginx.conf
  fi
  WEB_USER=${GMWAF_WEB_USER:-}
  if [ -z "$WEB_USER" ]; then
    # 运行中的 worker 进程用户最可靠；其次是 nginx.conf 的 user 指令
    WEB_USER=$(ps -eo user,comm 2>/dev/null | awk '$2=="nginx" && $1!="root"{print $1}' | head -1 || true)
    [ -n "$WEB_USER" ] || WEB_USER=$(grep -hoE '^[ \t]*user[ \t]+[A-Za-z0-9_-]+' "$NGINX_CONF" 2>/dev/null | awk '{print $2}' | head -1 || true)
    [ -n "$WEB_USER" ] || WEB_USER=nginx
  fi
}

# 平滑重载：优先 nginx -s reload（依赖编译时的 pid 路径），失败则直接向 master 进程发 HUP
reload_nginx() {
  local master
  master=$(pgrep -o -x nginx 2>/dev/null || true)
  if [ -z "$master" ]; then
    log "nginx 未运行，跳过重载"
    return 0
  fi
  if ! "$NGINX" -s reload >/dev/null 2>&1; then
    kill -HUP "$master" 2>/dev/null || true
  fi
  log "nginx 已平滑重载"
}

# 当前机器架构（amd64 / arm64），用于选择守护进程二进制
host_arch() {
  local m
  m=$(uname -m)
  case "$m" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "$m" ;;
  esac
}
