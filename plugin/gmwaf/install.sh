#!/bin/bash
# GmWaf 宝塔面板插件安装脚本（面板以 `bash install.sh install|uninstall` 在插件目录下调用）
# install   : 释放自带的安装包 payload/（如有）→ 接入 nginx（deploy/install.sh：预检、修补、重载、站点检查，幂等）
#             → 安装并启动守护进程 gmwafd
# uninstall : 停止守护进程，移除 nginx 中的 gmwaf 区块并重载（保留配置与日志）
#
# 面板"导入插件"上传的完整包在插件目录下带有 payload/（结构与离线包一致）：
#   payload/engine payload/rules payload/deploy   引擎、规则、部署脚本
#   payload/bin/gmwafd_linux_<arch>               守护进程二进制（amd64 / arm64，按当前机器选择）
#   payload/data/ip2region_v4.xdb                 IP 归属地库
# 文件释放与权限修正由 payload/deploy/install-files.sh 完成（与一键安装脚本共用同一份逻辑）：
# 首次安装全部释放到 /www/server/gmwaf；升级时更新引擎、部署脚本、守护进程和规则文件（用户对内置规则的改动保存在
# conf/rules-overlay.json，升级前由安装脚本把旧版本直接改在规则文件里的改动迁移过去），所有配置保留。
# 面板导入后会把插件目录整体 chmod 600，权限必须由安装脚本修正。
BASE=${GMWAF_BASE:-/www/server/gmwaf}
PLUGIN_DIR=$(cd "$(dirname "$0")" && pwd)
# 创建的目录和文件不继承面板进程的 umask（实测有面板是 0750），否则 Nginx worker 读不到引擎
umask 022

# 释放安装包；$1 = first（首次安装）或 upgrade
# 没有安装包（面板"修复"/重装）时不存在升级失败的情况；释放安装包后由 install-files.sh 提供真正的回滚函数
gmwaf_rollback_tree() { :; }

ExtractPayload() {
  local mode=$1 p="$PLUGIN_DIR/payload"
  [ -d "$p" ] || return 0
  mkdir -p "$BASE/deploy"
  cp -a "$p/deploy/." "$BASE/deploy/"
  . "$BASE/deploy/install-files.sh"
  gmwaf_install_tree "$p" "$mode"
  echo "payload extracted ($mode)"
}

Install() {
  echo 'Installing GmWaf ...'
  if [ -d "$BASE/engine" ]; then ExtractPayload upgrade; else ExtractPayload first; fi
  [ -d "$BASE/engine" ] || { echo "未找到引擎目录 $BASE/engine，请导入完整的插件包（含 payload/）后重试"; exit 1; }
  # 接入 nginx 并让新引擎生效：deploy/install.sh 幂等（预检 → 替换标记区块 → nginx -t 失败自动回滚 → 平滑重载 → 站点检查）
  # 预检或 nginx -t 失败：nginx.conf 已由 install.sh 回滚，这里把引擎文件也恢复到升级前的版本
  bash "$BASE/deploy/install.sh" || { gmwaf_rollback_tree; echo "引擎安装失败，未改动线上配置"; exit 1; }
  # 守护进程（控制台与站点自动同步都依赖它）
  bash "$BASE/deploy/install-daemon.sh" || { echo "守护进程安装失败"; exit 1; }
  rm -rf "$BASE/backup/prev"
  # 图标复制到面板图标目录（软件商店列表显示）
  for ext in png svg; do
    if [ -f "$PLUGIN_DIR/icon.$ext" ]; then
      cp -f "$PLUGIN_DIR/icon.$ext" "/www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.$ext" 2>/dev/null || true
    fi
  done
  # 安装包已全部释放，删除以节省空间（面板"修复"/重装时直接使用 /www/server/gmwaf 里的文件）
  rm -rf "$PLUGIN_DIR/payload"
  echo 'Install OK'
}

Uninstall() {
  echo 'Uninstalling GmWaf ...'
  systemctl disable --now gmwafd.service 2>/dev/null || true
  rm -f /etc/systemd/system/gmwafd.service
  systemctl daemon-reload 2>/dev/null || true
  if [ -f "$BASE/deploy/uninstall.sh" ]; then
    bash "$BASE/deploy/uninstall.sh" 2>/dev/null || true
  fi
  rm -f /www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.png /www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.svg 2>/dev/null || true
  echo 'Uninstall OK'
}

case "${1}" in
  install) Install ;;
  uninstall) Uninstall ;;
  *) echo 'Error!'; exit 1 ;;
esac
