#!/bin/bash
# gmwaf :: deploy/install.sh  在服务器上以 root 执行
#
# 用途：初始化目录与默认配置 → 预检（独立临时 nginx 实例验证引擎可加载、可拦截）
#       → 幂等修补 nginx.conf（带 BEGIN/END 标记）→ nginx -t 失败自动回滚 → 平滑重载 → 线上基线检查
#
# 用法：bash install.sh [--no-reload] [--no-precheck] [--no-live]
#   --no-precheck  跳过临时实例预检（不建议）
#   --no-reload    只修补配置不重载 nginx（稍后手动 nginx -s reload）
#   --no-live      跳过线上站点基线检查
# 环境变量见 common.sh（GMWAF_BASE / GMWAF_NGINX / GMWAF_NGINX_CONF / GMWAF_WEB_USER，一般无需设置）。
# 兼容非宝塔环境：自动定位 nginx 与配置文件；没有宝塔站点目录时跳过站点基线检查。

set -euo pipefail

DST_DIR=$(cd "$(dirname "$0")" && pwd)
. "$DST_DIR/common.sh"
BASE=$GMWAF_BASE
DO_RELOAD=1; DO_PRECHECK=1; DO_LIVE=1
for a in "$@"; do
  case "$a" in
    --no-reload) DO_RELOAD=0 ;;
    --no-precheck) DO_PRECHECK=0 ;;
    --no-live) DO_LIVE=0 ;;
    *) echo "未知参数: $a" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "请以 root 运行"
detect_nginx
[ -n "$NGINX" ] && [ -x "$NGINX" ] || die "未找到 nginx 可执行文件（可设置 GMWAF_NGINX）"
[ -f "$BASE/engine/access.lua" ] || die "引擎文件缺失: $BASE/engine/access.lua"
[ -f "$BASE/rules/sqli.json" ] || die "规则文件缺失: $BASE/rules/"
[ -f "$NGINX_CONF" ] || die "未找到 nginx.conf: $NGINX_CONF（可设置 GMWAF_NGINX_CONF）"
# 先取输出再判断（pipefail 下 "cmd | grep -q" 可能因 SIGPIPE 被误判）
NGINX_V=$("$NGINX" -V 2>&1 || true)
printf '%s\n' "$NGINX_V" | grep -cE -- '--add-module=[^ ]*(lua[-_]nginx[-_]module|ngx_lua)|openresty' >/dev/null || log "提示: 该 nginx 可能未编译 ngx_lua 模块，预检会给出明确结果"
log "安装目录 $BASE；nginx: $NGINX；配置: $NGINX_CONF；运行用户: $WEB_USER"

# 安装前检测同类产品（宝塔网站防火墙 / luawaf 等已接入 Nginx 的 access 阶段 Lua 钩子，含 include 文件里的）：
# 有则拒绝安装。同一作用域只能有一个 access 阶段 Lua 钩子，见 common.sh gmwaf_check_conflicts
gmwaf_check_conflicts

# ---------------------------------------------------------------------
# 1. 目录 / 默认配置 / 权限
# ---------------------------------------------------------------------
mkdir -p "$BASE"/{conf,rules,logs/events,run,data,backup,bin}
FRESH_WHITELIST=0
for f in "$DST_DIR"/defaults/*.json; do
  n=$(basename "$f")
  if [ ! -f "$BASE/conf/$n" ]; then
    cp "$f" "$BASE/conf/$n"
    log "写入默认配置 conf/$n"
    [ "$n" = "ip_whitelist.json" ] && FRESH_WHITELIST=1
  fi
done
# 首次安装：把本机各网卡的地址加进白名单（面板、计划任务、本机脚本发出的请求不经过防火墙）
if [ "$FRESH_WHITELIST" -eq 1 ]; then
  python3 - "$BASE/conf/ip_whitelist.json" <<'PY' || log "提示: 自动添加本机地址到白名单失败，可在控制台「IP 黑白名单」中手动添加"
import json, re, subprocess, sys
p = sys.argv[1]
d = json.load(open(p, encoding='utf-8'))
have = {it.get('ip') for it in d.get('items', [])}
ips = []
# 优先 ip 命令：只取 inet 后的地址（跳过 brd 广播地址），失败时退回 hostname -I
for cmd in (['ip', '-o', '-4', 'addr', 'show', 'scope', 'global'], ['hostname', '-I']):
    try:
        out = subprocess.check_output(cmd, universal_newlines=True, stderr=subprocess.DEVNULL)
    except Exception:
        continue
    if cmd[0] == 'ip':
        for line in out.splitlines():
            parts = line.split()
            if 'inet' in parts:
                ips.append(parts[parts.index('inet') + 1].split('/')[0])
    else:
        ips += re.findall(r'\b(\d+\.\d+\.\d+\.\d+)\b', out)
    if ips:
        break
added = []
for ip in ips:
    if ip.startswith('127.') or ip in have:
        continue
    d['items'].append({'ip': ip, 'note': '服务器自身地址（安装时自动添加）', 'expire': 0})
    have.add(ip)
    added.append(ip)
with open(p, 'w', encoding='utf-8') as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
if added:
    print('  已加入白名单的本机地址: ' + ' '.join(added))
PY
fi
if [ ! -s "$BASE/conf/secret" ]; then
  (head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n') > "$BASE/conf/secret"
  log "生成测试密钥 conf/secret"
fi
echo "$(date +%s).$RANDOM" > "$BASE/conf/.version"

# 代码/配置/脚本归 root 且不可被他人写；日志与运行目录归 nginx 运行用户（worker 需要写入），不参与递归 chown，
# 否则已生成的事件文件会被改成 root 所有导致 worker 无法追加。
for d in engine rules rules-orig conf deploy bin backup data; do
  [ -d "$BASE/$d" ] || continue
  chown -R root:root "$BASE/$d"
  find "$BASE/$d" -type f -exec chmod 644 {} \;
  find "$BASE/$d" -type d -exec chmod 755 {} \;
done
find "$BASE/engine" "$BASE/deploy" -name '*.sh' -exec chmod 755 {} \;
[ -f "$BASE/bin/gmwafd" ] && chmod 755 "$BASE/bin/gmwafd"
[ -f "$BASE/conf/daemon.json" ] && chmod 600 "$BASE/conf/daemon.json"
# 安装目录本身也必须能被 worker 进入：它由安装脚本按调用方的 umask 创建（可能是 750），这里不依赖 umask
chown root:root "$BASE"; chmod 755 "$BASE"
[ -f "$BASE/VERSION" ] && chmod 644 "$BASE/VERSION"
chown -R "$WEB_USER":"$WEB_USER" "$BASE/logs" "$BASE/run"
find "$BASE/logs" "$BASE/run" -type d -exec chmod 750 {} \;
chgrp "$WEB_USER" "$BASE/conf/secret"; chmod 640 "$BASE/conf/secret"

# 1b. IP 归属地库（可选）：缺失时尝试从官方仓库/镜像下载；失败不影响其余功能
XDB="$BASE/data/ip2region_v4.xdb"
if [ ! -s "$XDB" ]; then
  log "未找到 IP 归属地库 $XDB，尝试下载…"
  for u in \
    "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb" \
    "https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb" \
    "https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"; do
    if timeout 150 curl -fsSL --connect-timeout 20 --max-time 140 -o "$XDB.tmp" "$u" 2>/dev/null; then
      v=$(head -c 2 "$XDB.tmp" 2>/dev/null | od -An -tx1 | tr -d ' \n')
      if [ "$v" = "0300" ] || [ "$v" = "0200" ]; then
        mv -f "$XDB.tmp" "$XDB"; chmod 644 "$XDB"
        log "IP 归属地库已下载 ($(du -h "$XDB" | cut -f1)): $u"
        break
      fi
    fi
    rm -f "$XDB.tmp"
  done
  if [ ! -s "$XDB" ]; then
    log "提示: IP 归属地库下载失败。可手动上传到 $XDB，或在控制台「攻击地图」页点击「更新 IP 库」；此前地区限制与归属地功能暂不可用，其余功能正常。"
  fi
fi

# ---------------------------------------------------------------------
# 1c. 安装前的站点可用性基线（首次安装时生成，之后升级沿用同一份）
# ---------------------------------------------------------------------
BASELINE="$BASE/backup/baseline_before.txt"
if [ "$DO_LIVE" -eq 1 ] && [ ! -s "$BASELINE" ] && [ -d "$PANEL_VHOST_DIR" ] && ! grep -qE '# >>> (gmwaf|serverwaf):begin' "$NGINX_CONF"; then
  bash "$DST_DIR/smoke_live.sh" capture > "$BASELINE" 2>/dev/null || true
  [ -s "$BASELINE" ] && log "已生成站点可用性基线（$(wc -l < "$BASELINE") 个域名）"
fi

# ---------------------------------------------------------------------
# 2. 预检：独立临时实例
# ---------------------------------------------------------------------
if [ "$DO_PRECHECK" -eq 1 ]; then
  bash "$DST_DIR/precheck.sh" || die "预检失败，未改动 nginx.conf"
fi

# ---------------------------------------------------------------------
# 3. 修补 nginx.conf（幂等）
# ---------------------------------------------------------------------
# 首次接入前单独保存一份未被改动的 nginx.conf（永久保留，卸载排查时对照用）
if [ ! -f "$BASE/backup/nginx.conf.original" ] && ! grep -qE '# >>> (gmwaf|serverwaf):begin' "$NGINX_CONF"; then
  cp -a "$NGINX_CONF" "$BASE/backup/nginx.conf.original"
  log "已保存原始 nginx.conf → $BASE/backup/nginx.conf.original"
fi
BAK="$BASE/backup/nginx.conf.$(date +%Y%m%d_%H%M%S)"
cp -a "$NGINX_CONF" "$BAK"
log "已备份 nginx.conf → $BAK"
# 带时间戳的备份只保留最近 10 份（每次安装/升级都会备份一份）；nginx.conf.original 与卸载备份不计入
{ ls -1t "$BASE"/backup/nginx.conf.[0-9]* 2>/dev/null || true; } | tail -n +11 | while read -r old; do rm -f "$old"; done

# patch_conf <补 lua_load_resty_core off 1|0>：片段里的安装目录按实际 BASE 渲染后插入 nginx.conf
# 生效配置里没有任何 lua_package_path 时（较老的宝塔 Nginx 模板没有这一行，库里却有），由标记区块带一行，
# 卸载时随区块一起移除；已经有就不重复加（同一层两个 lua_package_path 会报 directive is duplicate）
MANAGED_LUA_PATH=
if [ -z "$(gmwaf_effective_lua_paths)" ]; then MANAGED_LUA_PATH=$(gmwaf_default_lua_path || true); fi
patch_conf() {
python3 - "$NGINX_CONF" "$DST_DIR/nginx-waf.conf" "$BASE" "$1" "$MANAGED_LUA_PATH" <<'PY'
import re, sys
conf, snippet_path, base, core_off = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
lua_path = sys.argv[5]
snippet = open(snippet_path, encoding='utf-8').read()
if base != '/www/server/gmwaf':
    snippet = snippet.replace('/www/server/gmwaf', base)
if lua_path:
    # 紧跟在 begin 标记之后
    i = snippet.index('\n') + 1
    snippet = snippet[:i] + ('# ngx_lua 自身要加载 resty.core，而安装时 Nginx 的生效配置里没有 lua_package_path；'
                            '这一行由 install.sh 维护，卸载时随区块一起移除\n' + lua_path + '\n') + snippet[i:]
if core_off == '1':
    snippet = snippet.replace('lua_shared_dict waf_cc', 'lua_load_resty_core off;\nlua_shared_dict waf_cc', 1)
if not snippet.endswith('\n'):
    snippet += '\n'
src = open(conf, encoding='utf-8').read()
# 同时清除 1.0 的旧标记区块（serverwaf）
new, n = re.subn(r'# >>> (?:gmwaf|serverwaf):begin.*?# <<< (?:gmwaf|serverwaf):end\n?', '', src, flags=re.S)
if n > 1:
    print('标记块数量异常', file=sys.stderr); sys.exit(1)
src = new
m = re.search(r'^[ \t]*lua_package_path[^;]*;[^\n]*\n', src, flags=re.M)
if not m:
    # http 块的开头：`http {` 一行写法，或宝塔模板的 `http` 换行后再写 `{`（不能插在两者之间）
    m = re.search(r'^http[ \t]*\{[^\n]*\n', src, flags=re.M | re.I)
    if not m:
        m = re.search(r'^http[ \t]*\n[ \t]*\{[^\n]*\n', src, flags=re.M | re.I)
if not m:
    print('未找到 http 块或 lua_package_path', file=sys.stderr); sys.exit(1)
pos = m.end()
out = src[:pos] + snippet + src[pos:]
open(conf, 'w', encoding='utf-8').write(out)
print('nginx.conf 已修补（标记块位于第 %d 行附近）' % (out[:pos].count('\n') + 1))
PY
}

# nginx -t 的输出先完整保存再匹配（pipefail 下 "cmd | grep -q" 可能因 SIGPIPE 被误判）
nginx_test() { TEST_OUT=$("$NGINX" -t 2>&1 || true); printf '%s\n' "$TEST_OUT" | grep -q 'test is successful'; }

patch_conf 0
if ! nginx_test && printf '%s\n' "$TEST_OUT" | grep -q "failed to load the 'resty.core' module"; then
  # ngx_lua 0.10.10～0.10.15 且缺少 resty.core：关闭强制加载（0.10.16 起该指令被忽略，而那些版本缺库时 Nginx 自身也无法启动）
  log "该 Nginx 的 ngx_lua 缺少 resty.core，在片段中加上 lua_load_resty_core off 后重试"
  cp -a "$BAK" "$NGINX_CONF"
  patch_conf 1
fi
if ! nginx_test; then
  cp -a "$BAK" "$NGINX_CONF"
  printf '%s\n' "$TEST_OUT" | sed 's/^/[nginx] /'
  if printf '%s\n' "$TEST_OUT" | grep -q "failed to load the 'resty.core' module"; then
    die "nginx -t 失败，已恢复原 nginx.conf。该 Nginx 的 ngx_lua 缺少 lua-resty-core 库（Nginx 自身也依赖它才能启动）：请安装 lua-resty-core 与 lua-resty-lrucache 并在 nginx.conf 的 lua_package_path 中加入其路径，或改用 OpenResty / 宝塔 Nginx"
  fi
  die "nginx -t 失败，已恢复原 nginx.conf"
fi

# ---------------------------------------------------------------------
# 4. 重载
# ---------------------------------------------------------------------
if [ "$DO_RELOAD" -eq 1 ]; then
  reload_nginx
else
  log "按 --no-reload 跳过重载，请手动执行: $NGINX -s reload"
fi

# ---------------------------------------------------------------------
# 5. 线上检查：心跳 + 站点基线
# ---------------------------------------------------------------------
if [ "$DO_RELOAD" -eq 1 ]; then
  sleep 3
  for i in 1 2 3 4 5; do
    [ -f "$BASE/run/runtime.json" ] && break
    sleep 1
  done
  if [ -f "$BASE/run/runtime.json" ]; then
    log "引擎心跳: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d.get("stats",{}); print("workers=%s requests=%s blocked=%s errors=%s invalid_rules=%d config_errors=%d" % (d.get("workers"), s.get("requests"), s.get("blocked"), s.get("errors"), len(d.get("invalid_rules",[])), len(d.get("config_errors",[]))))' "$BASE/run/runtime.json" 2>/dev/null || echo 'runtime.json 解析失败')"
  else
    log "警告: 未生成 $BASE/run/runtime.json，请检查 nginx 错误日志中的 [gmwaf] 条目"
  fi
fi

if [ "$DO_LIVE" -eq 1 ]; then
  bash "$DST_DIR/smoke_live.sh" || true
fi

log "安装完成。日志: $BASE/logs/events/  运行状态: $BASE/run/runtime.json"
