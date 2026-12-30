#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GmWaf 网关模式（原型）：由宝塔站点配置生成一个独立 Nginx 实例的配置。

独立实例加载同一套 GmWaf 引擎，在最前面拦截攻击，再把请求转发给原来的 Nginx（面板站点不变）。
  python3 gateway-gen.py --out /www/server/gmwaf/gateway/nginx.conf \
      [--vhost-dir /www/server/panel/vhost/nginx] [--cert-dir /www/server/panel/vhost/cert] \
      [--http-port 80 --https-port 443] [--backend-http 127.0.0.1:80 --backend-https 127.0.0.1:443] \
      [--only a.com,b.com] [--base /www/server/gmwaf] [--state-dir /www/server/gmwaf/gateway]
      [--extra-conf 文件] [--env NAME=VALUE …] [--dry-run]

要点（原型实测）：
  - 有 443 的站点转发到 https://127.0.0.1:443（带 SNI）：面板站点的"HTTP 跳转 HTTPS"按 $server_port != 443 判断，
    转到 80 端口会形成 301 死循环。
  - 证书直接引用面板的证书文件（nginx 主进程以 root 读取，worker 不需要权限）；面板续签后需要 reload 本实例。
  - 访客真实 IP：网关里引擎看到的就是真实连接地址；后端站点默认看到 127.0.0.1，需要在后端 nginx 配
    set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; 才能恢复（网关已传 X-Forwarded-For / X-Real-IP）。
"""
import argparse
import glob
import os
import re
import sys

PROXY_COMMON = '''        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;   # 覆盖而不是追加：客户端自带的 X-Forwarded-For 不可信，后端 real_ip 取到的才是真实连接地址
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_redirect off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_connect_timeout 10s;
        proxy_request_buffering off;  # 大文件上传直接流到后端，不在网关落盘
        proxy_buffering off;          # SSE / 流式响应即时输出
'''


def parse_vhost(path):
    """返回 [{names, ssl, cert, key}]，解析失败返回 []"""
    text = open(path, encoding='utf-8', errors='replace').read()
    out = []
    # 按花括号深度切出 server 块
    depth, start, i, n = 0, None, 0, len(text)
    while i < n:
        c = text[i]
        if c == '{':
            if depth == 0:
                # 只收集 server { … } 块（其它 http 级块跳过）
                m = re.search(r'(?<![A-Za-z0-9_])server\s*$', text[max(0, i - 40):i])
                start = (i - (len(text[max(0, i - 40):i]) - m.start())) if m else -1
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0 and start is not None:
                block = text[start:i + 1]
                if start >= 0:
                    names, ssl, cert, key = [], False, '', ''
                    m = re.search(r'server_name\s+([^;]+);', block)
                    if m:
                        names = [x for x in m.group(1).split() if x and not x.startswith('~') and x != '_']
                    for lm in re.finditer(r'listen\s+([^;]+);', block):
                        if 'ssl' in lm.group(1):
                            ssl = True
                    cm = re.search(r'ssl_certificate\s+(\S+?\.pem);', block)
                    km = re.search(r'ssl_certificate_key\s+(\S+?\.pem);', block)
                    if cm:
                        cert = cm.group(1)
                    if km:
                        key = km.group(1)
                    if names:
                        out.append({'names': names, 'ssl': ssl, 'cert': cert, 'key': key, 'file': os.path.basename(path)})
                start = None
        i += 1
    return out


def main():
    ap = argparse.ArgumentParser(description='生成 GmWaf 网关模式（原型）Nginx 配置')
    ap.add_argument('--out', default='')
    ap.add_argument('--vhost-dir', default='/www/server/panel/vhost/nginx')
    ap.add_argument('--cert-dir', default='/www/server/panel/vhost/cert')
    ap.add_argument('--base', default='/www/server/gmwaf')
    ap.add_argument('--http-port', type=int, default=80)
    ap.add_argument('--https-port', type=int, default=443)
    ap.add_argument('--backend-http', default='127.0.0.1:80')
    ap.add_argument('--backend-https', default='127.0.0.1:443')
    ap.add_argument('--only', default='', help='只生成这些站点（逗号分隔，匹配 server_name 或配置文件名）')
    ap.add_argument('--extra-conf', default='', help='追加到 http{} 末尾的配置片段（测试用）')
    ap.add_argument('--env', action='append', default=[], help='main 上下文的 env 指令，可重复（测试隔离用，如 GMWAF_CONF_DIR=/tmp/x/conf/）')
    ap.add_argument('--state-dir', default='', help='pid / 日志 / 临时文件目录（默认 <base>/gateway）')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--list', action='store_true', help='只输出站点名（每行一个：第一个域名 https=0/1 证书文件），不生成配置')
    a = ap.parse_args()
    if not a.list and not a.out:
        ap.error('缺少 --out')

    only = set(x.strip() for x in a.only.split(',') if x.strip())
    sites, skipped = [], []
    for path in sorted(glob.glob(os.path.join(a.vhost_dir, '*.conf'))):
        fn = os.path.basename(path)
        if fn.startswith('0.') or fn == 'phpfpm_status.conf':
            continue
        for s in parse_vhost(path):
            if only and not (set(s['names']) & only) and fn not in only and fn[:-5] not in only:
                continue
            # 证书文件必须存在才开 443
            if s['ssl']:
                if s['cert'] and s['key'] and os.path.exists(s['cert']) and os.path.exists(s['key']):
                    s['https'] = True
                else:
                    s['https'] = False
                    skipped.append('%s: 证书缺失，只开 HTTP' % s['names'][0])
            else:
                s['https'] = False
            s['names'] = sorted(set(s['names']))
            sites.append(s)
    if not sites:
        print('没有可用的站点配置', file=sys.stderr)
        sys.exit(1)

    if a.list:
        for s in sites:
            print('%s https=%d %s' % (s['names'][0], 1 if s['https'] else 0, s['cert'] if s['https'] else '-'))
        return
    g = a.state_dir or os.path.join(a.base, 'gateway')
    conf = []
    for e in a.env:
        conf.append('env %s;' % e.split('=', 1)[0])
    conf.append('# GmWaf 网关模式（原型）配置 — 由 deploy/gateway/gateway-gen.py 生成，请勿手改；重新生成后再 reload')
    conf.append('user www www;')
    conf.append('worker_processes auto;')
    conf.append('worker_rlimit_nofile 51200;')
    conf.append('error_log %s/error.log warn;' % g)
    conf.append('pid %s/nginx.pid;' % g)
    conf.append('events { worker_connections 10240; }')
    conf.append('http {')
    conf.append('    include /www/server/nginx/conf/mime.types;')
    conf.append('    default_type application/octet-stream;')
    conf.append('    sendfile on; tcp_nopush on; keepalive_timeout 60s; server_tokens off;')
    conf.append('    # 与面板 nginx 相同的 Lua 搜索路径（resty.core 是硬依赖，缺少时 nginx 无法启动）')
    conf.append('    lua_package_path "/www/server/nginx/lib/lua/?.lua;;";')
    conf.append('    lua_shared_dict waf_cc 32m; lua_shared_dict waf_evt 32m; lua_shared_dict waf_stat 4m; lua_shared_dict waf_lock 1m;')
    conf.append('    log_format gateway \'$remote_addr [$time_local] "$request" $status $body_bytes_sent "$http_user_agent" up=$upstream_addr rt=$request_time\';')
    conf.append('    access_log %s/access.log gateway;' % g)
    conf.append('    # 上传大小由后端站点决定，网关不另设上限（nginx 默认 1m 会让大文件上传在网关就被 413 拒绝）')
    conf.append('    client_max_body_size 0;')
    conf.append('    client_body_buffer_size 256k;')
    conf.append('    # 临时文件目录与面板 nginx 分开，避免两个实例共用目录')
    conf.append('    client_body_temp_path %s/client_temp; proxy_temp_path %s/proxy_temp; fastcgi_temp_path %s/fastcgi_temp; uwsgi_temp_path %s/uwsgi_temp; scgi_temp_path %s/scgi_temp;' % (g, g, g, g, g))
    conf.append('    map $http_upgrade $connection_upgrade { default upgrade; \'\' close; }')
    conf.append('    # 与 deploy/nginx-waf.conf 相同的四个钩子：init 设置目录全局变量，init_worker 写心跳，access 阶段拦截后放行的请求才进入 proxy_pass')
    conf.append('    init_by_lua_file %s/engine/init.lua;' % a.base)
    conf.append('    init_worker_by_lua_file %s/engine/init_worker.lua;' % a.base)
    conf.append('    access_by_lua_file %s/engine/access.lua;' % a.base)
    conf.append('    # 未纳管域名：引擎先按全局策略处理（保护模式会检测攻击），未拦截的直接断开')
    conf.append('    server { listen %d default_server; server_name _; return 444; }' % a.http_port)
    first_https = next((s for s in sites if s['https']), None)
    if first_https:
        # nginx 要求每个 ssl listen 都有证书：默认 server 借用第一个站点的证书，未纳管域名由引擎处理后直接断开
        conf.append('    server { listen %d ssl http2 default_server; server_name _; ssl_certificate %s; ssl_certificate_key %s; return 444; }' % (a.https_port, first_https['cert'], first_https['key']))
    indented = '\n'.join(('    ' + l) if l.strip() else l for l in PROXY_COMMON.rstrip('\n').split('\n'))
    for s in sites:
        names = ' '.join(s['names'])
        conf.append('')
        conf.append('    # %s' % s['file'])
        conf.append('    server {')
        conf.append('        listen %d;' % a.http_port)
        conf.append('        server_name %s;' % names)
        conf.append('        location / {')
        conf.append('            proxy_pass http://%s;' % a.backend_http)
        conf.append(indented)
        conf.append('        }')
        conf.append('    }')
        if s['https']:
            conf.append('    server {')
            conf.append('        listen %d ssl http2;' % a.https_port)
            conf.append('        server_name %s;' % names)
            conf.append('        ssl_certificate %s;' % s['cert'])
            conf.append('        ssl_certificate_key %s;' % s['key'])
            conf.append('        ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers HIGH:!aNULL:!MD5; ssl_session_cache shared:SSL:10m; ssl_session_timeout 10m;')
            conf.append('        location / {')
            # 面板站点按 $server_port != 443 做 HTTP→HTTPS 跳转，必须转到后端 443（TLS 握手带 SNI）
            conf.append('            proxy_pass https://%s;' % a.backend_https)
            conf.append('            proxy_ssl_server_name on; proxy_ssl_name $host; proxy_ssl_protocols TLSv1.2 TLSv1.3; proxy_ssl_verify off;')
            conf.append(indented)
            conf.append('        }')
            conf.append('    }')
    if a.extra_conf:
        conf.append('    # --extra-conf')
        conf.append(open(a.extra_conf, encoding='utf-8').read().rstrip('\n'))
    conf.append('}')
    text = '\n'.join(conf) + '\n'

    for s in sites:
        print('站点 %-40s http=%s https=%s%s' % (s['names'][0] + (('', ' (+%d 别名)' % (len(s['names']) - 1))[len(s['names']) > 1]), a.http_port, a.https_port if s['https'] else '-', ''))
    for m in skipped:
        print('  跳过 443：%s' % m)
    if a.dry_run:
        print(text)
        return
    os.makedirs(g, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    tmp = a.out + '.tmp'
    open(tmp, 'w', encoding='utf-8').write(text)
    os.replace(tmp, a.out)
    print('已生成 %s（%d 个站点）' % (a.out, len(sites)))


if __name__ == '__main__':
    main()
