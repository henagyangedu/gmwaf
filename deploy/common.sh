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

# ---------------------------------------------------------------------------------------------
# 宝塔面板相关（只在装有面板的机器上由一键安装脚本 / uninstall.sh 调用）
#
# 面板的 bt restart 是先 kill -9 面板进程、再启动。如果本脚本正运行在面板自己的进程树里
# （面板的网页终端、面板的计划任务），面板一停，本脚本也跟着被结束，重启停在"停"和"启"之间，
# 面板就再也起不来。所以重启一律放到独立会话里执行，并等面板端口恢复后才返回。
# ---------------------------------------------------------------------------------------------

# 是否运行在面板自己的进程树里：沿父进程链查找命令行含 BT-Panel / BT-Task 的进程
gmwaf_in_panel_tree() {
  local pid=$$ cmd
  while [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null; do
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || break
    case "$cmd" in *BT-Panel*|*BT-Task*) return 0 ;; esac
    pid=$(awk '/^PPid:/{print $2}' "/proc/$pid/status" 2>/dev/null)
  done
  return 1
}

# 面板主进程 / 任务进程的 pid（判断方式与面板启动脚本一致）
gmwaf_panel_pids() { ps -eo pid=,args= 2>/dev/null | awk '/BT-Panel|runserver:app/ && !/awk|grep/ {printf "%s ", $1}'; }
gmwaf_panel_task_pids() { ps -eo pid=,args= 2>/dev/null | awk '/BT-Task|task\.py/ && !/awk|grep/ {printf "%s ", $1}'; }

# 本机探测面板端口：有 HTTP 响应（任何状态码）即视为在运行。没装 curl 时无法探测，按进程判断为准
gmwaf_panel_alive() {
  local port scheme code
  command -v curl >/dev/null 2>&1 || return 0
  port=$(tr -d '\r\n' < /www/server/panel/data/port.pl 2>/dev/null)
  [ -n "$port" ] || return 2
  scheme=http
  [ "$(tr -d '\r\n' < /www/server/panel/data/ssl.pl 2>/dev/null)" = "True" ] && scheme=https
  code=$(curl -sk -o /dev/null -m 3 -w '%{http_code}' "$scheme://127.0.0.1:$port/" 2>/dev/null) || true
  [ -n "$code" ] && [ "$code" != "000" ]
}

# 等面板恢复：先等旧进程（$1，空格分隔的 pid）全部退出，再等主进程、任务进程重新出现且端口有响应，最长 $2 秒
gmwaf_wait_panel() {
  local old=$1 limit=$2 i p alive
  for i in $(seq 1 15); do
    alive=0
    for p in $old; do kill -0 "$p" 2>/dev/null && alive=1; done
    [ "$alive" -eq 0 ] && break
    sleep 1
  done
  for i in $(seq 1 "$limit"); do
    sleep 1
    [ -n "$(gmwaf_panel_pids)" ] && [ -n "$(gmwaf_panel_task_pids)" ] && gmwaf_panel_alive && return 0
  done
  return 1
}

# 在独立会话里执行 bt restart 并等面板恢复。$1 说明为什么要重启（写进提示）。面板已恢复返回 0；没有恢复返回 1
gmwaf_panel_restart() {
  local why=$1 bt_bin old logf setsid_bin
  bt_bin=$(command -v bt 2>/dev/null)
  old=$(gmwaf_panel_pids)
  if [ -z "$bt_bin" ] || [ -z "$old" ]; then
    log "面板未在运行（或找不到 bt 命令），跳过面板重启"
    return 0
  fi
  # 重启输出只给 root 看（面板启动时可能打印面板账号信息），成功后删除
  logf=$GMWAF_BASE/run/bt-restart.log
  [ -d "$GMWAF_BASE/run" ] || logf=/tmp/gmwaf-bt-restart.log
  ( umask 077; : > "$logf" )
  if gmwaf_in_panel_tree; then
    echo
    log "注意：本命令是在宝塔面板的网页终端（或面板的计划任务）里运行的。$why，需要重启面板；"
    log "      重启时这个终端的连接会断开，属于正常现象：面板几秒后自动恢复，重新打开面板即可。"
  else
    log "$why，正在重启面板（约 5～10 秒）……"
  fi
  # 独立会话 + 脱离输入输出：当前终端即使随面板一起被结束，重启也会走完
  setsid_bin=$(command -v setsid 2>/dev/null)
  ${setsid_bin:+$setsid_bin} nohup sh -c "'$bt_bin' restart" >>"$logf" 2>&1 </dev/null &
  if gmwaf_wait_panel "$old" 90; then
    rm -f "$logf"
    log "面板已恢复"
    return 0
  fi
  log "面板在 90 秒内没有恢复，再执行一次 bt start……"
  ${setsid_bin:+$setsid_bin} nohup sh -c "'$bt_bin' start" >>"$logf" 2>&1 </dev/null &
  if gmwaf_wait_panel "" 60; then
    rm -f "$logf"
    log "面板已恢复"
    return 0
  fi
  echo
  log "错误：面板仍然无法访问。GmWaf 已安装完成并在运行，不受影响。"
  log "      请在 SSH 或服务器控制台里（不要在面板的网页终端里）执行：bt restart"
  grep -a -E 'Starting|Stopping|done|failed|Error|错误' "$logf" 2>/dev/null | tail -n 8 | sed 's/^/      /'
  return 1
}
