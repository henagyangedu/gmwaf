#!/bin/bash
# gmwaf :: deploy/uninstall.sh  移除 nginx.conf 中的 gmwaf 区块并重载
# 用法：bash uninstall.sh [--purge|--full] [--no-reload]
#   --purge  同时删除 /www/server/gmwaf（含配置、日志、数据库）。默认保留。
#   --full   等于 --purge，并移除宝塔面板插件（插件目录与图标）。
# 环境变量见 common.sh。
set -euo pipefail
DST_DIR=$(cd "$(dirname "$0")" && pwd)
. "$DST_DIR/common.sh"
BASE=$GMWAF_BASE
PURGE=0; DO_RELOAD=1
for a in "$@"; do case "$a" in --purge) PURGE=1 ;; --full) PURGE=1; FULL=1 ;; --no-reload) DO_RELOAD=0 ;; esac; done

[ "$(id -u)" -eq 0 ] || { echo "请以 root 运行" >&2; exit 1; }
detect_nginx

# 停止并移除守护进程（未安装时各命令直接跳过）。
# 不要用 "systemctl list-unit-files | grep -q" 判断是否存在：pipefail 下 grep -q 一匹配就退出，
# systemctl 随后收到 SIGPIPE 以非零码结束，整条管道被判失败，这段就会被整体跳过（gmwafd 继续运行）。
HAD_WAFD=0
if [ -f /etc/systemd/system/gmwafd.service ]; then HAD_WAFD=1; fi
systemctl disable --now gmwafd.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/gmwafd.service
systemctl daemon-reload 2>/dev/null || true
systemctl reset-failed gmwafd.service 2>/dev/null || true
if pgrep -x gmwafd >/dev/null 2>&1; then
  echo "[gmwaf] 警告: gmwafd 进程仍在运行，请手动结束: pkill -x gmwafd" >&2
elif [ "$HAD_WAFD" -eq 1 ]; then
  log "已停止并移除 gmwafd 服务"
else
  log "gmwafd 服务未安装，跳过"
fi

# 同时识别 1.0 的旧标记（serverwaf），保证旧区块也能被清除
if [ -n "$NGINX_CONF" ] && [ -f "$NGINX_CONF" ] && grep -qE '# >>> (gmwaf|serverwaf):begin' "$NGINX_CONF"; then
  mkdir -p "$BASE/backup"
  BAK="$BASE/backup/nginx.conf.before-uninstall.$(date +%Y%m%d_%H%M%S)"
  cp -a "$NGINX_CONF" "$BAK"
  python3 - "$NGINX_CONF" <<'PY'
import re, sys
conf = sys.argv[1]
src = open(conf, encoding='utf-8').read()
new, n = re.subn(r'# >>> (?:gmwaf|serverwaf):begin.*?# <<< (?:gmwaf|serverwaf):end\n?', '', src, flags=re.S)
if n == 0:
    print('未找到标记块', file=sys.stderr); sys.exit(1)
open(conf, 'w', encoding='utf-8').write(new)
print('已移除 gmwaf 区块')
PY
  if ! "$NGINX" -t >/dev/null 2>&1; then
    cp -a "$BAK" "$NGINX_CONF"; echo "nginx -t 失败，已恢复" >&2; exit 1
  fi
  if [ "$DO_RELOAD" -eq 1 ]; then
    reload_nginx
  fi
else
  log "nginx.conf 中没有 gmwaf 区块，跳过"
fi

if [ "${FULL:-0}" -eq 1 ] && [ -d /www/server/panel ]; then
  rm -rf /www/server/panel/plugin/gmwaf
  rm -f /www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.png /www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.svg
  # 软件商店列表每次请求都会重新扫描插件目录，条目随之消失；重启面板只是为了清掉首页"常用软件"之类的缓存。
  # 在面板自己的网页终端 / 计划任务里执行时不重启：重启会连带结束本脚本，面板起不来（见 common.sh）
  if gmwaf_in_panel_tree; then
    log "已移除宝塔面板插件（面板里已打开的页面请刷新一次）"
  else
    gmwaf_panel_restart "让面板忘掉已移除的插件" || true
    log "已移除宝塔面板插件"
  fi
fi

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$BASE"
  log "已删除 $BASE"
else
  log "已保留 $BASE（配置与日志）。彻底删除请加 --purge（连面板插件一起删用 --full）"
fi
