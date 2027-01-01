#!/bin/bash
# GmWaf 感梦nginx防火墙 · 一键安装脚本（同时是离线包内的安装入口）
#
# 在线安装（root 下执行；默认从 Gitee 下载，失败自动切换 GitHub；下载后校验 SHA256）：
#   curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash
# 离线安装：把 gmwaf-<版本>-linux-<架构>.tar.gz 上传到服务器，解压后执行  bash gmwaf/install.sh
#
# 参数：
#   --mirror <url>    下载源前缀（其下直接存放 VERSION、SHA256SUMS 与发布包），用于内网镜像或本地测试
#   --version <ver>   安装指定版本（默认最新，即仓库中的 VERSION 文件）
#   --no-plugin       不安装宝塔面板插件（检测不到宝塔面板时自动跳过）
#   --base <dir>      安装目录（默认 /www/server/gmwaf）
# 环境变量 GMWAF_NGINX / GMWAF_NGINX_CONF / GMWAF_WEB_USER 见 deploy/common.sh（一般无需设置）。
# 安装过程：释放文件到安装目录 → 预检（独立临时 nginx 实例验证引擎可加载、可拦截）
#           → 幂等修补 nginx.conf（nginx -t 失败自动回滚）→ 平滑重载 → 站点可用性检查 → 安装并启动守护进程 gmwafd
# 升级与首次安装使用同一条命令；配置、规则改动、日志与数据库都会保留。卸载：bash /www/server/gmwaf/deploy/uninstall.sh
set -u -o pipefail
# 创建的目录和文件不继承调用方的 umask（面板网页终端、登录 shell 可能是 027），否则 Nginx worker 读不到引擎
umask 022

usage() {
  sed -n '2,/^set -u/p' "$0" | sed '$d' | sed -e 's/^# \{0,1\}//' | grep -v '^$' | head -20
  echo
  echo "用法: bash install.sh [--mirror <url>] [--version <ver>] [--no-plugin] [--base <dir>]"
}

log() { echo -e "[gmwaf] $*"; }
die() { echo -e "[gmwaf] 错误: $*" >&2; exit 1; }

MIRROR_OPT=; VERSION_OPT=; NO_PLUGIN=0
BASE=${GMWAF_BASE:-/www/server/gmwaf}
while [ $# -gt 0 ]; do
  case "$1" in
    --mirror) MIRROR_OPT=${2:-}; shift ;;
    --version) VERSION_OPT=${2:-}; shift ;;
    --no-plugin) NO_PLUGIN=1 ;;
    --base) BASE=${2:-}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; echo; die "未知参数: $1" ;;
  esac
  shift
done
export GMWAF_BASE=$BASE

[ "$(id -u)" -eq 0 ] || die "请以 root 运行"
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die "需要 curl 或 wget"
command -v sha256sum >/dev/null 2>&1 || die "需要 sha256sum（coreutils）"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "暂不支持该 CPU 架构: $(uname -m)（目前提供 amd64 / arm64）" ;;
esac

fetch() { # fetch <url> <输出文件>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 15 --max-time 900 --retry 2 -o "$2" "$1" 2>/dev/null
  else
    wget -q -T 15 -O "$2" "$1" 2>/dev/null
  fi
}

# ---------------------------------------------------------------------
# 1. 定位发布包：脚本就在解压后的包内（离线）→ 直接使用；否则在线下载
# ---------------------------------------------------------------------
WORK=
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK"; true; }
trap cleanup EXIT

SELF=${BASH_SOURCE[0]:-}
SRC=
if [ -f "$SELF" ] && [ -d "$(dirname "$SELF")/engine" ] && [ -d "$(dirname "$SELF")/deploy" ]; then
  SRC=$(cd "$(dirname "$SELF")" && pwd)
  PKG_VER=$(tr -d ' \t\r\n' < "$SRC/VERSION" 2>/dev/null || echo '-')
  log "离线安装：使用 $SRC（版本 $PKG_VER）"
else
  WORK=$(mktemp -d /tmp/gmwaf-install.XXXXXX)
  # 每个下载源：元数据前缀|发布包地址模板（@VER@ 替换为版本号）
  MIRRORS=(
    "https://gitee.com/lyhcms/gmwaf/raw/master|https://gitee.com/lyhcms/gmwaf/releases/download/v@VER@"
    "https://raw.githubusercontent.com/henagyangedu/gmwaf/master|https://github.com/henagyangedu/gmwaf/releases/download/v@VER@"
  )
  if [ -n "$MIRROR_OPT" ]; then
    MIRROR_OPT=${MIRROR_OPT%/}
    MIRRORS=("$MIRROR_OPT|$MIRROR_OPT" "${MIRRORS[@]}")
  fi
  FILE=
  download_release() {
    local m meta assets ver file sums got
    ver=$VERSION_OPT
    [ "$ver" = "latest" ] && ver=
    ver=${ver#v}
    for m in "${MIRRORS[@]}"; do
      meta=${m%%|*}; assets=${m#*|}
      if [ -z "$ver" ]; then
        fetch "$meta/VERSION" "$WORK/VERSION" || continue
        ver=$(tr -d ' \t\r\n' < "$WORK/VERSION" 2>/dev/null)
        [ -n "$ver" ] || continue
      fi
      fetch "$meta/SHA256SUMS" "$WORK/SHA256SUMS" || continue
      file="gmwaf-$ver-linux-$ARCH.tar.gz"
      assets=${assets//@VER@/$ver}
      log "下载 $assets/$file"
      fetch "$assets/$file" "$WORK/$file" || continue
      sums=$(grep -E "[ *]$file\$" "$WORK/SHA256SUMS" | head -1 | cut -d' ' -f1)
      if [ -z "$sums" ]; then log "SHA256SUMS 中没有 $file，尝试下一个下载源"; continue; fi
      got=$(sha256sum "$WORK/$file" | cut -d' ' -f1)
      if [ "$got" != "$sums" ]; then log "SHA256 校验不一致，尝试下一个下载源"; continue; fi
      PKG_VER=$ver; FILE=$file
      log "已下载 gmwaf $ver（linux/$ARCH），SHA256 校验通过"
      return 0
    done
    return 1
  }
  download_release || die "下载失败：请检查网络，或从 https://gitee.com/lyhcms/gmwaf/releases 手动下载 gmwaf-$VERSION_OPT-linux-$ARCH.tar.gz 后执行 bash gmwaf/install.sh"
  tar -xzf "$WORK/$FILE" -C "$WORK" || die "解压失败"
  SRC="$WORK/gmwaf"
  [ -d "$SRC/engine" ] && [ -d "$SRC/deploy" ] || die "发布包结构不正确"
fi

# ---------------------------------------------------------------------
# 1b. 安装前检测同类产品：生效的 Nginx 配置（含所有 include）里已有别的 access 阶段 Lua 钩子
#     （宝塔网站防火墙 / luawaf 等）时拒绝安装。放在写入任何文件之前，被拒绝的机器上不留痕迹
# ---------------------------------------------------------------------
. "$SRC/deploy/common.sh"
detect_nginx
gmwaf_check_conflicts

# ---------------------------------------------------------------------
# 2. 释放文件到安装目录（升级时保留配置与已有规则；逻辑与宝塔插件共用 deploy/install-files.sh）
# ---------------------------------------------------------------------
FIRST=1
[ -d "$BASE/engine" ] && FIRST=0
mkdir -p "$BASE/deploy"
cp -a "$SRC/deploy/." "$BASE/deploy/" || die "无法写入 $BASE"
. "$BASE/deploy/common.sh"
. "$BASE/deploy/install-files.sh"
MODE=first
[ "$FIRST" -eq 0 ] && MODE=upgrade
gmwaf_install_tree "$SRC" "$MODE" "$ARCH" || die "释放文件失败"
log "文件已安装到 $BASE（$MODE，linux/$ARCH）"

# ---------------------------------------------------------------------
# 3. 接入 nginx 并启动守护进程
# ---------------------------------------------------------------------
# 预检或 nginx -t 失败：nginx.conf 已由 deploy/install.sh 回滚，这里把引擎文件也恢复到升级前的版本
bash "$BASE/deploy/install.sh" || { gmwaf_rollback_tree; die "引擎安装失败（见上方输出）：未改动线上配置，文件已恢复到升级前的版本"; }
bash "$BASE/deploy/install-daemon.sh" || die "守护进程安装失败（见上方输出）"
rm -rf "$BASE/backup/prev"

# ---------------------------------------------------------------------
# 4. 宝塔面板插件（可选）
# ---------------------------------------------------------------------
# 面板每次请求都扫描 plugin/ 目录并从磁盘读取页面壳、静态资源和 info.json，首次安装和只改前端都不用重启面板；
# 面板进程里缓存的只有插件主程序 gmwaf_main.py，它内容变了才需要重启（gmwaf_panel_restart 见 deploy/common.sh）
if [ "$NO_PLUGIN" -eq 0 ]; then
  if [ -d /www/server/panel/plugin ] && [ -d "$BASE/plugin/gmwaf" ]; then
    PD=/www/server/panel/plugin/gmwaf
    MAIN_CHANGED=0
    if [ -f "$PD/gmwaf_main.py" ] && ! cmp -s "$BASE/plugin/gmwaf/gmwaf_main.py" "$PD/gmwaf_main.py"; then MAIN_CHANGED=1; fi
    rm -rf "$PD" && mkdir -p /www/server/panel/plugin && cp -a "$BASE/plugin/gmwaf" "$PD" \
      && chmod -R go-w "$PD" && find "$PD" -type f -exec chmod 644 {} + && find "$PD" -type d -exec chmod 755 {} + \
      || die "面板插件复制失败"
    for ext in png svg; do
      [ -f "$PD/icon.$ext" ] && cp -f "$PD/icon.$ext" "/www/server/panel/BTPanel/static/img/soft_ico/ico-gmwaf.$ext"
    done
    log "宝塔面板插件已安装：软件商店 → 已安装 → 感梦nginx防火墙（已打开的面板页面请刷新一次）"
    if [ "$MAIN_CHANGED" -eq 1 ]; then
      gmwaf_panel_restart "插件主程序有更新" || exit 1
    fi
  else
    log "未检测到宝塔面板（或使用了 --no-plugin），跳过面板插件；引擎与守护进程已生效"
  fi
fi

# ---------------------------------------------------------------------
# 5. 结果
# ---------------------------------------------------------------------
CUR_MODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mode",""))' "$BASE/conf/global.json" 2>/dev/null)
echo
log "GmWaf 感梦nginx防火墙 $PKG_VER 安装完成（linux/$ARCH，$MODE）"
echo "      安装目录 $BASE    配置 $BASE/conf    日志 $BASE/logs/events/    状态 $BASE/run/runtime.json"
echo "      服务名 gmwafd（systemctl status gmwafd）"
if [ "$CUR_MODE" = "observe" ]; then
  echo "      当前为观察模式：命中规则的请求只记录到攻击日志，不拦截（手动加入黑名单的 IP 仍会拦截）"
  echo "      建议运行 1～3 天，确认攻击日志里没有被误判的正常请求后，在控制台总览页点击「切换为拦截模式」"
fi
if [ -d /www/server/panel/plugin/gmwaf ]; then
  echo "      控制台：宝塔面板 → 软件商店 → 已安装 → 感梦nginx防火墙"
else
  echo "      接口：守护进程监听 127.0.0.1:6886（令牌见 $BASE/conf/daemon.json）；控制台需配合宝塔面板插件使用"
fi
echo "      卸载：bash $BASE/deploy/uninstall.sh（加 --purge 连同配置和日志一起删除，--full 连面板插件一起删除）"
