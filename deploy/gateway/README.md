# 网关模式（原型）

T7 原型：用**独立 Nginx 实例**加载同一套 GmWaf 引擎，站在最前面拦截，再把请求转发给原来的 Nginx（宝塔站点不改）。
目的有两个：验证雷池式"转发网关"在本机是否可行，以及为非宝塔环境的独立部署打基础。**这是原型，不是正式功能**；
`gateway-test.sh` 只用临时端口（18080/18443）和临时配置启动一个独立实例，不改动线上 nginx.conf 与站点配置，结束后自动清理。

## 文件

| 文件 | 作用 |
|---|---|
| `gateway-gen.py` | 读取 `/www/server/panel/vhost/nginx/*.conf`，生成独立实例的 `nginx.conf`（每个站点一个 HTTP 块 + 一个 HTTPS 块，证书直接引用面板的证书文件） |
| `gateway-test.sh` | 在服务器上运行的原型验证（31 项），见下文 |

```bash
# 生成配置（原型默认写到 /www/server/gmwaf/gateway/nginx.conf；先 --dry-run 查看）
python3 /www/server/gmwaf/deploy/gateway/gateway-gen.py --out /www/server/gmwaf/gateway/nginx.conf
python3 /www/server/gmwaf/deploy/gateway/gateway-gen.py --list            # 列出能识别到的站点
# 启动独立实例（原型验证用临时端口；正式接管时用 80/443）
/www/server/nginx/sbin/nginx -c /www/server/gmwaf/gateway/nginx.conf
# 验证
bash /www/server/gmwaf/deploy/gateway/gateway-test.sh
```

## 实测结论（2026-12-31，本机 31 项全部通过）

| 难点 | 结论 |
|---|---|
| 引擎加载 | 独立实例必须带上 `deploy/nginx-waf.conf` 的三个钩子（`lua_shared_dict waf_*`、`init_by_lua_file`、`access_by_lua_file`；worker 初始化在首个请求时进行，不配 `init_worker_by_lua_file`）和主配置的 `lua_package_path`（resty.core 是硬依赖）。漏掉 `init_by_lua_file` 时引擎不会写心跳、也不拦截 |
| HTTP → HTTPS 跳转 | 面板站点的跳转按 `$server_port != 443` 判断，**HTTPS 流量必须转到 `https://127.0.0.1:443`（带 SNI）**，转到 80 端口会形成 301 死循环；HTTP 流量转到 80 由站点自己决定跳转（ACME `/.well-known/` 验证因此仍能走通） |
| 证书 | 直接引用 `/www/server/panel/vhost/cert/<站点>/fullchain.pem`：nginx 主进程以 root 读取，worker 不需要目录权限。面板续签后写的是同一路径，**需要 reload 网关实例**（可由 systemd timer 每日 reload 或监听文件变化）。无证书的站点只开 HTTP；默认 server 借用第一个站点的证书，未纳管域名由引擎处理后直接 444 |
| 真实访客 IP | 网关里引擎看到的就是真实连接地址（NAT / 云主机下即公网来源）。后端站点默认只看到 127.0.0.1，需要在后端 nginx 的 `http{}` 加 `set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; real_ip_recursive on;`（宝塔：`/www/server/nginx/conf/nginx.conf`）。网关用 `proxy_set_header X-Forwarded-For $remote_addr` **覆盖**而不是追加：实测客户端伪造的 `X-Forwarded-For: 203.0.113.9` 到后端仍是 127.0.0.1。若网关前面还有 CDN，来源 IP 的还原交给引擎的"可信代理"设置，后端日志里会是 CDN 节点地址 |
| WebSocket | `map $http_upgrade $connection_upgrade` + `proxy_http_version 1.1` + 透传 `Upgrade` / `Connection` 头，实测头能原样到达后端；`proxy_read_timeout 300s` 避免长连接被掐 |
| 大文件上传 | `client_max_body_size 0`（nginx 默认 1m 会在网关就 413）+ `proxy_request_buffering off`，实测 30MB 一次到达后端（31457488 字节）。注意：HTTP/2 上传仍会先落到 `client_body_temp_path`（error.log 里有 `buffered to a temporary file` 警告），属正常现象，磁盘 IO 可按需调 `client_body_buffer_size` |
| 80/443 接管 | **推荐 iptables `nat PREROUTING REDIRECT`**：外部 80/443 → 网关端口，面板 nginx 继续监听 80/443 但只剩回环可达；网关到 `127.0.0.1:80/443` 的回环流量不经过 PREROUTING，实测不受影响。另一种"让面板 nginx 只监听 127.0.0.1"要改所有站点模板，面板会覆盖，不推荐。本机 nat 表已有 docker 的 DOCKER 链，规则要加在它之后、且确认 docker 没有发布 80/443 |
| 与嵌入模式的关系 | 网关模式下后端站点看到的是回环地址（在白名单里），嵌入引擎等于不工作 —— 切换到网关模式时应 `uninstall.sh` 移除嵌入区块；控制台 / 守护进程 / 规则 / 配置 / 授权全部复用，只是事件来自网关实例（`GMWAF_LOG_DIR`/`GMWAF_RUN_DIR` 可指向不同目录） |

## 正式开发需要补的（估算）

1. 安装/卸载：`gateway.sh enable|disable|reload`（生成配置、写 iptables 规则并持久化、systemd 服务、证书变化后 reload 的 timer）。
2. 控制台开关：「防护模式：嵌入 / 网关」，切换时自动处理嵌入区块与网关实例的互斥。
3. 站点发现：原型只解析 `server_name` / `listen` / `ssl_certificate`；反代类站点（`proxy_pass`）、含 `include extension/*.conf` 的站点需要把 location 规则一并搬过来或直接 `proxy_pass` 整站（原型已是整站转发，基本够用）。
4. 真实 IP：切换到网关模式时自动在后端 nginx.conf 写入 `real_ip` 三行，并在卸载时移除。
5. 非宝塔环境：网关即入口 nginx，`gateway-gen.py` 的站点来源换成 GmWaf 自己的站点列表即可，同时控制台需要脱离面板运行（独立登录）。

## 已知限制（原型）

- 没有安装/卸载脚本，没有 iptables 持久化；`gateway-test.sh` 的 REDIRECT 只在临时端口上验证原理。
- 网关实例与面板 nginx 各有一份 `waf_*` 共享字典（CC 计数、封禁状态互不相通）；网关模式下以网关为准。
- 后端站点的访问日志里仍是 127.0.0.1，除非配置 `real_ip`；GmWaf 的"网站监控报表"读的正是这些访问日志，网关模式下必须配置 `real_ip` 才能按访客统计。
