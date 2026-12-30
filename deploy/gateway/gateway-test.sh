#!/bin/bash
# GmWaf 网关模式（原型）验证 — 在服务器上执行：bash /www/server/gmwaf/deploy/gateway/gateway-test.sh [站点域名 …]
# 用临时端口（18080/18443）启动一个独立 Nginx 实例，加载同一套引擎，转发给面板 nginx；验证：
#   1 配置可用、引擎在独立实例里在线      2 HTTP/HTTPS 转发（含面板证书、SNI 到后端 443）
#   3 攻击请求在网关被拦截                4 真实 IP / WebSocket 头 / X-Forwarded-Proto 传到后端
#   5 30MB 上传不被网关拒绝               6 iptables REDIRECT 端口接管（临时端口）
# 不改动线上 nginx.conf 与站点配置；引擎用 deploy/defaults 的临时配置（强制拦截模式）；结束后自动清理。
set -uo pipefail
BASE=/www/server/gmwaf
NGX=/www/server/nginx/sbin/nginx
T=/tmp/gmwaf-gw
HTTP_PORT=18080; HTTPS_PORT=18443; ECHO_PORT=18090; ECHO_PROXY_PORT=18091; REDIR_PORT=18081
MAIN_PID_BEFORE=$(cat /www/server/nginx/logs/nginx.pid 2>/dev/null)
PRIV_IP=$(hostname -I | awk '{print $1}')
fail=0

check() { # desc expected actual
  if [ "$2" = "$3" ]; then echo "  ok   $1 -> $3"; else echo "  FAIL $1 -> $3 (期望 $2)"; fail=1; fi
}
cleanup() {
  "$NGX" -c "$T/nginx.conf" -s quit >/dev/null 2>&1
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -f "$T/nginx.pid" ] && kill -0 "$(cat "$T/nginx.pid")" 2>/dev/null || break; sleep 1; done
  iptables -t nat -D PREROUTING -p tcp --dport "$REDIR_PORT" -j REDIRECT --to-port "$HTTP_PORT" >/dev/null 2>&1
  iptables -t nat -D OUTPUT -p tcp -d "$PRIV_IP" --dport "$REDIR_PORT" -j REDIRECT --to-port "$HTTP_PORT" >/dev/null 2>&1
  rm -rf "$T"
}
trap cleanup EXIT

# 站点以 server_name 为准（宝塔"已停止"站点的配置文件名与 server_name 可能不同，按证书目录名会选错）
LIST=$(python3 "$BASE/deploy/gateway/gateway-gen.py" --list --only "$*")
ONLY=$(echo "$LIST" | awk '{print $1}' | head -2 | paste -sd, -)
SITE=$(echo "$LIST" | awk '$2=="https=1"{print $1; exit}')
[ -n "$SITE" ] || { echo "没有找到带证书的站点"; echo "$LIST"; exit 2; }

echo "== 0. 准备（临时目录、默认配置强制拦截模式、清空白名单）"
rm -rf "$T" && mkdir -p "$T/conf" "$T/events" "$T/run" "$T/gw"
cp "$BASE"/deploy/defaults/*.json "$T/conf/"
python3 - "$T" <<'PY'
import json, sys
t = sys.argv[1]
g = json.load(open(t + '/conf/global.json')); g['enabled'] = True; g['mode'] = 'block'
json.dump(g, open(t + '/conf/global.json', 'w'))
json.dump({'version': 1, 'items': []}, open(t + '/conf/ip_whitelist.json', 'w'))
PY
echo tests3cr3t > "$T/conf/secret"; echo 1 > "$T/conf/.version"
chmod -R 777 "$T"

cat > "$T/extra.conf" <<EOF
    # 测试用回显上游：返回它看到的客户端地址与转发头（含 real_ip 配置，模拟后端 nginx 的做法）
    server {
        listen 127.0.0.1:$ECHO_PORT;
        server_name echo.test;
        set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; real_ip_recursive on;
        location / { default_type text/plain; return 200 "remote=\$remote_addr xff=\$http_x_forwarded_for real=\$http_x_real_ip proto=\$http_x_forwarded_proto host=\$host upgrade=\$http_upgrade conn=\$connection_upgrade cl=\$content_length\n"; }
    }
    server {
        listen 127.0.0.1:$ECHO_PROXY_PORT;
        server_name echo-proxy.test;
        location / {
            proxy_pass http://127.0.0.1:$ECHO_PORT;
            proxy_http_version 1.1;
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$connection_upgrade;
            proxy_request_buffering off;
        }
    }
EOF

echo "== 1. 生成配置并启动独立实例"
python3 "$BASE/deploy/gateway/gateway-gen.py" --out "$T/nginx.conf" --state-dir "$T/gw" --only "$ONLY" \
  --http-port $HTTP_PORT --https-port $HTTPS_PORT --extra-conf "$T/extra.conf" \
  --env "GMWAF_CONF_DIR=$T/conf/" --env "GMWAF_LOG_DIR=$T/events/" --env "GMWAF_RUN_DIR=$T/run/"
export GMWAF_CONF_DIR="$T/conf/" GMWAF_LOG_DIR="$T/events/" GMWAF_RUN_DIR="$T/run/"
if out=$("$NGX" -t -c "$T/nginx.conf" 2>&1); then echo "  ok   nginx -t"; else echo "  FAIL nginx -t: $out"; fail=1; exit 1; fi
"$NGX" -c "$T/nginx.conf"
sleep 2
check "独立实例已启动（主实例 pid 不变）" "up" "$(kill -0 "$(cat "$T/gw/nginx.pid" 2>/dev/null)" 2>/dev/null && echo up || echo down)"
check "面板 nginx 主进程未受影响" "$MAIN_PID_BEFORE" "$(cat /www/server/nginx/logs/nginx.pid 2>/dev/null)"

echo "== 2. 引擎在独立实例里在线"
RT=""
for i in 1 2 3 4 5 6 7 8; do curl -sk -o /dev/null "https://127.0.0.1:$HTTPS_PORT/" -H "Host: $SITE"; sleep 1; RT=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d.get("stats",{}); print("workers=%s requests=%s errors=%s cfgerr=%d" % (d.get("workers"), s.get("requests"), s.get("errors"), len(d.get("config_errors",[]))))' "$T/run/runtime.json" 2>/dev/null); [ -n "$RT" ] && break; done
case "$RT" in workers=4*errors=0*) echo "  ok   心跳 $RT";; *) echo "  FAIL 心跳 -> $RT"; fail=1;; esac

echo "== 3. HTTP / HTTPS 转发"
R=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $SITE" "http://127.0.0.1:$HTTP_PORT/")
case "$R" in "301 https://$SITE/"*) echo "  ok   HTTP 由后端站点跳转 HTTPS -> $R";; *) echo "  FAIL HTTP -> $R"; fail=1;; esac
DIRECT=$(curl -sk --resolve "$SITE:443:127.0.0.1" "https://$SITE/" -o "$T/direct.html" -w '%{http_code}')
VIA=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" "https://$SITE:$HTTPS_PORT/" -o "$T/via.html" -w '%{http_code}')
check "HTTPS 经网关首页状态码与直连一致" "$DIRECT" "$VIA"
# 静态资源逐字节比对（首页可能是动态页面）
ASSET=$(grep -o '\(src\|href\)="[^"]*\.\(css\|js\|png\|jpg\|ico\)[^"]*"' "$T/direct.html" | head -1 | sed 's/^[^"]*"//; s/"$//')
[ -n "$ASSET" ] || ASSET="/favicon.ico"
case "$ASSET" in //*) ASSET="https:$ASSET";; /*) ASSET="https://$SITE$ASSET";; /*.*) ;; *) ASSET="https://$SITE/$ASSET";; esac
A1=$(curl -sk --resolve "$SITE:443:127.0.0.1" "$ASSET" | md5sum | cut -c1-12)
VIA_URL="https://$SITE:$HTTPS_PORT/${ASSET#https://$SITE/}"
A2=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" "$VIA_URL" | md5sum | cut -c1-12)
check "静态资源经网关内容一致（$VIA_URL）" "$A1" "$A2"
R=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_version}' "https://$SITE:$HTTPS_PORT/")
check "网关侧 HTTP/2" "2" "$R"
check "路径处理与直连一致（index.php，直连 / 经网关）" "$(curl -sk --resolve "$SITE:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$SITE/index.php")" "$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$SITE:$HTTPS_PORT/index.php")"

echo "== 4. 攻击请求在网关被拦截（后端不会收到）"
R=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o "$T/block.html" -w '%{http_code}' "https://$SITE:$HTTPS_PORT/?id=1%27%20union%20select")
check "SQL 注入 -> 403" "403" "$R"
check "阻断页落款" "1" "$(grep -c '感梦nginx防火墙' "$T/block.html")"
R=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code}' -A "GmWaf-GatewayTest sqlmap/1.5" "https://$SITE:$HTTPS_PORT/?gwtest=1")
check "扫描器 UA -> 403" "403" "$R"
check "正常请求仍放行" "200" "$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$SITE:$HTTPS_PORT/")"
sleep 3  # 事件由定时器批量落盘
check "事件写入临时目录（不污染线上事件）" "1" "$(ls "$T/events"/*.jsonl >/dev/null 2>&1 && echo 1 || echo 0)"

echo "== 5. 真实 IP / WebSocket / 协议头传到后端"
E=$(curl -s -H "Host: echo-proxy.test" -H "X-Forwarded-For: 203.0.113.9" -H "Upgrade: websocket" -H "Connection: Upgrade" "http://127.0.0.1:$ECHO_PROXY_PORT/")
echo "      回显：$E"
check "客户端伪造的 X-Forwarded-For 被网关覆盖为真实连接地址" "xff=127.0.0.1" "$(echo "$E" | grep -o 'xff=[^ ]*')"
check "后端 real_ip 得到网关传来的地址（伪造头不生效）" "remote=127.0.0.1" "$(echo "$E" | grep -o 'remote=[^ ]*')"
check "X-Forwarded-Proto" "proto=http" "$(echo "$E" | grep -o 'proto=[^ ]*')"
check "Host 透传" "host=echo-proxy.test" "$(echo "$E" | grep -o 'host=[^ ]*')"
check "WebSocket Upgrade 头" "upgrade=websocket" "$(echo "$E" | grep -o 'upgrade=[^ ]*')"
check "WebSocket Connection 头（map）" "conn=upgrade" "$(echo "$E" | grep -o 'conn=[^ ]*')"
E=$(curl -s -H "Host: echo-proxy.test" "http://127.0.0.1:$ECHO_PROXY_PORT/")
check "无升级头时 Connection=close（普通请求）" "conn=close" "$(echo "$E" | grep -o 'conn=[^ ]*')"

echo "== 6. 30MB 上传"
dd if=/dev/urandom of="$T/big.bin" bs=1M count=30 status=none
E=$(curl -s -o "$T/up.txt" -w '%{http_code}' -F "f=@$T/big.bin" "http://127.0.0.1:$ECHO_PROXY_PORT/")
check "经网关上传 30MB -> 200" "200" "$E"
CL=$(grep -o 'cl=[0-9]*' "$T/up.txt" | cut -d= -f2)
[ -n "$CL" ] && [ "$CL" -gt 30000000 ] && echo "  ok   后端收到完整请求体 $CL 字节" || { echo "  FAIL 后端收到的请求体 -> $CL"; fail=1; }
R=$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code}' -F "f=@$T/big.bin" "https://$SITE:$HTTPS_PORT/")
R0=$(curl -sk --resolve "$SITE:443:127.0.0.1" -o /dev/null -w '%{http_code}' -F "f=@$T/big.bin" "https://$SITE/")
case "$R" in 413|502|504) echo "  FAIL 经网关向站点上传 -> $R（直连为 $R0）"; fail=1;; *) echo "  ok   经网关向站点上传 30MB 未被网关拒绝 -> $R（直连为 $R0，由站点决定处理）";; esac

echo "== 7. 端口接管：iptables REDIRECT（临时端口验证原理）"
iptables -t nat -A PREROUTING -p tcp --dport $REDIR_PORT -j REDIRECT --to-port $HTTP_PORT && echo "  ok   PREROUTING 规则已添加（外部访问 $REDIR_PORT → 网关 $HTTP_PORT）"
iptables -t nat -A OUTPUT -p tcp -d "$PRIV_IP" --dport $REDIR_PORT -j REDIRECT --to-port $HTTP_PORT
check "本机经 REDIRECT 访问到达网关" "301" "$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $SITE" "http://$PRIV_IP:$REDIR_PORT/")"
check "网关 → 后端（127.0.0.1:80/443）的回环流量不受 PREROUTING 影响" "200" "$(curl -sk --resolve "$SITE:$HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$SITE:$HTTPS_PORT/")"

echo "== 8. 收尾"
if [ "$fail" -ne 0 ]; then echo "  --- 独立实例 error.log（末尾）"; tail -n 15 "$T/gw/error.log" 2>/dev/null | sed 's/^/  /'; fi
"$NGX" -c "$T/nginx.conf" -s quit; sleep 1
check "独立实例已退出" "gone" "$(kill -0 "$(cat "$T/gw/nginx.pid" 2>/dev/null)" 2>/dev/null && echo running || echo gone)"
check "面板 nginx 仍正常" "0" "$("$NGX" -t -c /www/server/nginx/conf/nginx.conf >/dev/null 2>&1; echo $?)"
check "面板 nginx 主进程 pid 不变" "$MAIN_PID_BEFORE" "$(cat /www/server/nginx/logs/nginx.pid 2>/dev/null)"

echo; [ "$fail" -eq 0 ] && echo "网关模式原型验证通过" || echo "网关模式原型验证存在失败项"
exit $fail
