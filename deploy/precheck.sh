#!/bin/bash
# gmwaf :: deploy/precheck.sh
# 用独立临时 nginx 实例（127.0.0.1 固定候选端口、独立前缀、独立日志目录）验证：
#   引擎可加载、配置可解析、规则可编译、能拦截恶意请求、不误拦正常请求。
# 整个过程不影响线上 nginx。
set -uo pipefail
DST_DIR=$(cd "$(dirname "$0")" && pwd)
. "$DST_DIR/common.sh"
BASE=$GMWAF_BASE
detect_nginx
[ -n "$NGINX" ] && [ -x "$NGINX" ] || { echo "[precheck] 未找到 nginx"; exit 1; }
T=$(mktemp -d /tmp/gmwaf-precheck.XXXXXX)
mkdir -p "$T"/{logs,conf,body,events,run}
chmod 755 "$T"; chown "$WEB_USER":"$WEB_USER" "$T/events" "$T/run"; chmod 750 "$T/events" "$T/run"
# worker 要读临时配置目录（引擎配置）和站点目录，不依赖调用方的 umask
chmod 755 "$T/logs" "$T/conf" "$T/body"
echo '<!doctype html><html><body><h1>ok</h1></body></html>' > "$T/body/index.html"
echo 'body{color:#333}' > "$T/body/style.css"

PORT=18999
for p in 18999 18998 18997 18996 18995; do
  if ! (echo > /dev/tcp/127.0.0.1/$p) 2>/dev/null; then PORT=$p; break; fi
done

# mime.types：宝塔在 /www/server/nginx/conf，其它环境在 nginx 的 conf 目录（都找不到就不 include，只影响静态类型）
MT=""
if [ -f /www/server/nginx/conf/mime.types ]; then MT=/www/server/nginx/conf/mime.types
elif [ -f "$(dirname "$NGINX_CONF")/mime.types" ]; then MT=$(dirname "$NGINX_CONF")/mime.types
else MT=$(find /etc/nginx /usr/local/nginx/conf /usr/share/nginx -name mime.types 2>/dev/null | head -1 || true); fi
# 临时实例沿用生效配置的 Lua 搜索路径（可能写在主配置，也可能在面板插件放进 vhost 目录的 include 里）：
# ngx_lua 0.10.16 起 resty.core 是硬依赖，没有这行临时实例会直接启动失败；生效配置里没有就用默认库目录
LUA_PATHS=$(gmwaf_lua_path_lines)

# write_conf <补 lua_load_resty_core off 1|0>：片段按实际安装目录渲染后缩进放入 http 块
write_conf() {
  local snip
  snip=$(sed -e "s#/www/server/gmwaf#$BASE#g" "$DST_DIR/nginx-waf.conf")
  if [ "$1" = "1" ]; then
    snip=$(printf '%s\n' "$snip" | sed -e 's#^lua_shared_dict waf_cc#lua_load_resty_core off;\n&#')
  fi
  snip=$(printf '%s\n' "$snip" | sed -e 's#^#    #')
  local mime=""
  [ -n "$MT" ] && mime="    include $MT;"
  cat > "$T/conf/nginx.conf" <<EOF
env GMWAF_LOG_DIR;
env GMWAF_RUN_DIR;
env GMWAF_CONF_DIR;
env GMWAF_RULES_DIR;
user $WEB_USER;
worker_processes 1;
error_log $T/logs/error.log info;
pid $T/logs/nginx.pid;
events { worker_connections 64; }
http {
$LUA_PATHS
$mime
$snip
    access_log off;
    server {
        listen 127.0.0.1:$PORT;
        server_name waf-precheck.local;
        root $T/body;
        index index.html;
        location / { try_files \$uri \$uri/ =404; }
    }
}
EOF
}

export GMWAF_LOG_DIR="$T/events/"
export GMWAF_RUN_DIR="$T/run/"
# 临时实例使用出厂默认配置（强制开启、拦截模式）与原始规则副本：要验证的是引擎和出厂规则本身，
# 不能受线上用户配置影响——新安装默认是观察模式，若沿用线上配置，"攻击请求应返回 403"的用例必然失败。
mkdir -p "$T/conf"
cp "$DST_DIR"/defaults/*.json "$T/conf/"
python3 - "$T/conf/global.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding='utf-8'))
d['enabled'] = True
d['mode'] = 'block'
with open(p, 'w', encoding='utf-8') as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
PY
T_SECRET=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "$T_SECRET" > "$T/conf/secret"
echo 1 > "$T/conf/.version"
chmod 755 "$T/conf"; chmod 644 "$T"/conf/*
RULES=$BASE/rules-orig
[ -d "$RULES" ] || RULES=$BASE/rules
export GMWAF_CONF_DIR="$T/conf/" GMWAF_RULES_DIR="$RULES/"
start_tmp() { "$NGINX" -p "$T/" -c "$T/conf/nginx.conf" >/dev/null 2>&1; }
stop_tmp() { "$NGINX" -p "$T/" -c "$T/conf/nginx.conf" -s quit >/dev/null 2>&1; sleep 1; }

write_conf 0
if ! start_tmp; then
  if grep -q "failed to load the 'resty.core' module" "$T/logs/error.log" 2>/dev/null; then
    # ngx_lua 0.10.10～0.10.15 且缺少 resty.core：关闭强制加载后重试（install.sh 修补 nginx.conf 时会做同样处理）
    echo "[precheck] 该 nginx 的 ngx_lua 缺少 resty.core，改用 lua_load_resty_core off 重试"
    write_conf 1
  fi
  if ! start_tmp; then
    echo "[precheck] 临时 nginx 启动失败"
    if grep -q "failed to load the 'resty.core' module" "$T/logs/error.log" 2>/dev/null; then
      echo "  原因: 该 Nginx 的 ngx_lua 缺少 lua-resty-core 库（Nginx 自身也依赖它才能启动）。请安装 lua-resty-core 与 lua-resty-lrucache 并加入 lua_package_path，或改用 OpenResty / 宝塔 Nginx"
    fi
    head -20 "$T/logs/error.log" 2>/dev/null | sed 's/^/    /'
    rm -rf "$T"; exit 1
  fi
fi
sleep 1.5
unset GMWAF_LOG_DIR GMWAF_RUN_DIR GMWAF_CONF_DIR GMWAF_RULES_DIR

SECRET=$T_SECRET
H=(-H "Host: waf-precheck.local" -H "X-GmWaf-Test: $SECRET")
U="http://127.0.0.1:$PORT"
fail=0
chk() { # desc expect status   （expect 为 '!' 表示"只要不是 403"）
  local desc="$1" expect="$2" got="$3"
  if [ "$expect" = "$got" ]; then
    echo "  ok   $desc -> $got"
  elif [ "$expect" = "!" ] && [ "$got" != "403" ]; then
    echo "  ok   $desc -> $got"
  else
    echo "  FAIL $desc -> $got (期望 $expect)"; fail=1
  fi
}
code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" "$@"; }

echo "[precheck] 临时实例端口 $PORT"
chk "正常首页"            200 "$(code "$U/")"
chk "静态资源(带参数)"    200 "$(code "$U/style.css?v=1.2")"
chk "ACME 目录放行"       '!'  "$(code "$U/.well-known/acme-challenge/testtoken")"
chk "正常自定义请求头"    200 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -H 'X-Request-Id: 7f3c9a1e-2b4d-4c8e-9a0f-1e2d3c4b5a69' -H 'Referer: https://www.google.com/search?q=widgets' "$U/")"
chk "SQL注入参数"         403 "$(code "$U/?id=1%27%20union%20select%201,2,3--")"
chk "XSS 参数"            403 "$(code "$U/?q=%3Cscript%3Ealert(1)%3C/script%3E")"
chk "敏感目录 .git"       403 "$(code "$U/.git/config")"
chk "敏感文件 .env"       403 "$(code "$U/.env")"
chk "路径穿越"            403 "$(code "$U/?f=../../../etc/passwd")"
chk "扫描器 UA"           403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Host: waf-precheck.local" -H "X-GmWaf-Test: $SECRET" -A "sqlmap/1.5" "$U/")"
chk "POST 命令注入"       403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -d 'cmd=; cat /etc/passwd' "$U/")"
chk "上传 PHP 文件"       403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -F 'file=@/etc/hostname;filename=shell.php' "$U/")"
chk "中文参数"            '!'  "$(code --get --data-urlencode 'q=中文测试' "$U/")"
chk "JSON 文本"           '!'  "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -H 'Content-Type: application/json' -d '{"title":"hello","body":"<p>world</p>"}' "$U/")"
chk "Log4Shell（请求头）" 403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -H 'X-Api-Version: ${jndi:ldap://127.0.0.1/x}' "$U/")"
chk "伪造 Content-Type"   403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -H 'Content-Type: image/png' -d '{"cmd":"; cat /etc/passwd"}' "$U/")"
chk "静态后缀+攻击参数"   403 "$(code "$U/style.css?v=1%27%20union%20select%201")"
chk "XXE 外部实体"        403 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "${H[@]}" -H 'Content-Type: application/xml' -d '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>' "$U/")"
BLK=$(curl -s -m 5 "${H[@]}" "$U/.git/config")
if echo "$BLK" | grep -q '感梦nginx防火墙' && echo "$BLK" | grep -q 'IP'; then chk "阻断页内容" 200 200; else chk "阻断页内容" 200 500; fi

# GMWAF_PRECHECK_HOOK：临时实例还开着时执行外部检查脚本（规则回归语料 deploy/corpus_check.sh），
# 参数：URL 测试密钥 临时目录 nginx 路径。脚本自己改写临时配置、发送请求并按事件日志核对
if [ -n "${GMWAF_PRECHECK_HOOK:-}" ]; then
  bash "$GMWAF_PRECHECK_HOOK" "$U" "$T_SECRET" "$T" "$NGINX" || fail=1
fi

# 正常 UA + 无测试头（白名单 IP 127.0.0.1 应直接放行）
chk "白名单 IP 放行"      200 "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$U/")"

# 等待事件刷盘（flush 定时器每 0.5 秒一次；优雅退出时未刷盘的事件会丢失）
sleep 2
stop_tmp
pgrep -f "gmwaf-precheck" >/dev/null 2>&1 && { sleep 2; pkill -9 -f "gmwaf-precheck" 2>/dev/null; } || true

if grep -qE 'init_by_lua error|init_worker_by_lua error|access_by_lua\([^)]*\) error|\[gmwaf\]|cannot|failed to load' "$T/logs/error.log"; then
  echo "[precheck] 错误日志中出现引擎错误："
  grep -E 'init_by_lua error|init_worker_by_lua error|access_by_lua\([^)]*\) error|\[gmwaf\]|cannot|failed to load' "$T/logs/error.log" | head -20 | sed 's/^/    /'
  fail=1
fi
# worker 反复崩溃（段错误等）：表现为所有请求返回 000。引擎本身出错只会报 Lua 错误，不会让 worker 崩溃，
# 所以这里是该 Nginx 的 Lua 模块（ngx_lua / LuaJIT 编译版本）不稳定
CRASHES=$(grep -cE 'worker process [0-9]+ exited on signal (4|6|7|11)' "$T/logs/error.log" 2>/dev/null || true)
if [ "${CRASHES:-0}" -gt 0 ]; then
  echo "  FAIL 临时实例的 worker 崩溃 ${CRASHES} 次（$("$NGINX" -v 2>&1 | head -1)）：该 Nginx 的 Lua 模块（ngx_lua / LuaJIT）在这个环境里不稳定"
  echo "       建议：在面板里重新安装 / 编译 Nginx（或改用 OpenResty）后再安装本软件"
  fail=1
fi
if [ -f "$T/run/runtime.json" ]; then
  python3 - "$T/run/runtime.json" <<'PY' || fail=1
import json, sys
d = json.load(open(sys.argv[1]))
errs = d.get('config_errors') or []
inv = d.get('invalid_rules') or []
st = d.get('stats', {})
print('  心跳: workers=%s requests=%s blocked=%s errors=%s flush_errors=%s' % (d.get('workers'), st.get('requests'), st.get('blocked'), st.get('errors'), st.get('flush_errors')))
le = d.get('last_errors') or {}
for k in ('engine', 'flush'):
    if le.get(k): print('  最近错误[%s]: %s' % (k, le[k]))
if errs:
    print('  配置错误:'); [print('    -', e) for e in errs]
if inv:
    print('  无效规则:'); [print('    -', r.get('id'), r.get('err')) for r in inv]
sys.exit(1 if (errs or inv or (st.get('errors') or 0) > 0 or (st.get('flush_errors') or 0) > 0) else 0)
PY
else
  echo "  FAIL 未生成心跳文件 runtime.json"; fail=1
fi
EV=$(cat "$T"/events/*.jsonl 2>/dev/null | wc -l)
echo "  事件写入: $EV 条"
[ "$EV" -ge 8 ] || { echo "  FAIL 事件数量过少"; fail=1; }

rm -rf "$T"
if [ "$fail" -eq 0 ]; then echo "[precheck] 通过"; exit 0; fi
echo "[precheck] 失败"; exit 1
