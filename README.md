# GmWaf · 感梦nginx防火墙

[![License](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.8.1-green.svg)](VERSION)

**自研的 Nginx-Lua 网站防火墙（WAF）**：直接运行在现有 Nginx 的 `access` 阶段，不重编译 Nginx、不改站点配置、随时可卸载回滚。可作为宝塔面板插件使用，也可以在任意带 `ngx_lua` 的 Nginx / OpenResty 上一键安装。

![总览](docs/images/dashboard.png)

## 特点

- **零侵入**：只在 `nginx.conf` 中插入一段带标记的配置，平滑重载生效；卸载后 `nginx.conf` 与安装前逐字节一致。
- **安全兜底**：安装前用独立临时实例预检，`nginx -t` 失败自动回滚；引擎异常一律放行请求（fail-open），不会拖垮网站。
- **热加载**：配置修改 1 秒内生效，无需重载 Nginx。
- **默认观察**：新安装为观察模式，只记录不拦截，确认无误报后一键切换为拦截模式。
- **开源引擎**：规则引擎、规则库与部署脚本以 GPL-3.0 开源，可审计、可修改。
- **中文优先**：归属地、国家 / 地区全部中文显示，境内可精确到省份。

## 功能一览

| 模块 | 说明 |
|---|---|
| 规则防护 | 内置 7 类 206 条规则：SQL 注入、XSS、命令 / 代码注入、路径穿越 / 文件包含、敏感文件 / 目录、扫描器 / 恶意客户端、恶意文件上传；三档防御等级；可启停、编辑、新增自定义规则；规则库在线更新（可回退），您的改动在更新后保留 |
| 更新 | 新版本检测（顶栏提示）与控制台一键升级：运行官方一键脚本，预检失败自动回滚，日志实时可见；规则库在线更新；均支持内网镜像 |
| CC 防御 | 每 IP 周期内请求计数，处置方式：直接封禁 / JS 挑战 / 验证码（人机验证）；静态资源可不计数；主流搜索引擎蜘蛛放行 |
| 自动封禁 | 同一 IP 在时间窗口内命中攻击规则达到阈值后自动临时封禁 |
| IP 黑白名单 | 全局 + 站点级，支持 IPv4 / IPv6 / CIDR、备注与到期时间，手动封禁 / 解封 |
| URL / 参数白名单 | 匹配的 URL 或参数跳过规则检测，用于消除误报 |
| 地区限制 | 黑名单 / 白名单两种方式；内置地区、大洲、省份、国家 / 地区与自定义分组（如「欧美日」）；基于离线 IP 库，可在线更新 |
| 开放时间 | 按 7 × 24 小时网格设置可访问时段，全局 + 站点两级；内置法定节假日与调休（可在线更新、逐日指定）；非开放时间显示提示页；例外 IP 只跳过时间检查 |
| 站点运行模式 | 每个站点单独选择：拦截 / 观察 / 停机维护，或跟随全局（不防护保留为独立选项）；站点列表直接显示各站点实际生效的防御等级、CC、地区限制、开放时间，可筛选、批量设置 |
| 停机维护 | 站点暂时对外关闭：访客看到维护页（503 + Retry-After），可设截止时间自动恢复、放行 IP；证书续签不受影响 |
| 阻断 / 拒绝 | 每个防护项目可分别选择：阻断（静默断开，不给任何提示）或拒绝（返回说明页面）；地区限制默认阻断，其余默认拒绝 |
| 攻击来源 | 按 IP / 国家聚合攻击次数、类型、主要攻击域名、封禁状态；一键封禁、加白 |
| 攻击地图 | 世界地图上的攻击来源与走向：飞线从攻击源指向服务器位置，国内按省份；国家 / 省份 / 城市排行；服务器位置自动识别或手动指定 |
| 日志与报表 | 攻击日志（归属地、访问域名、命中规则）、封锁记录、操作日志、网站监控报表；导出 CSV |
| 模拟攻击 | 从服务器本机发送 26 个构造用例，逐条显示命中规则，不影响线上 |
| 配置管理 | 导入 / 导出全部配置与规则；站点自动同步；操作日志 |
| Pro 功能 | 机器绑定授权码激活：品牌阻断页、攻击通知（邮件 / 钉钉 / 企业微信 / 飞书 / Slack）、报表导出 CSV、更长日志保留；到期自动降级为免费版，防护不受影响 |

更多截图见[控制台使用指南](docs/guide.md)。

## 快速开始

**环境要求**：Linux amd64 / arm64，root 权限，带 `ngx_lua` 模块的 Nginx（宝塔面板安装的 Nginx 或 OpenResty 均可）。详见[安装与升级](docs/install.md)。

### 方式一：一键脚本

```bash
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash
```

### 方式二：宝塔面板「导入插件」

1. 在 [Releases](https://gitee.com/lyhcms/gmwaf/releases) 下载 `gmwaf-panel-plugin-<版本>.zip`。
2. 宝塔面板 → 软件商店 → 第三方应用 → 「导入插件」→ 选择 zip → 「确定安装」。
3. 列表中打开「感梦nginx防火墙」→ 设置。

### 方式三：离线包

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf gmwaf-1.8.1-linux-amd64.tar.gz && cd gmwaf && bash install.sh
```

### 安装后

1. 打开控制台，确认总览页显示「引擎在线」。
2. 在「模拟攻击」页验证防护是否生效。
3. 新安装默认是观察模式。运行 1～3 天，确认攻击日志里没有被误判的正常请求后，点击总览页的「切换为拦截模式」。

## 文档

- [安装与升级](docs/install.md) — 环境要求、三种安装方式、参数、装完如何验证、升级
- [控制台使用指南](docs/guide.md) — 每个页面的用途与每项设置的含义
- [卸载](docs/uninstall.md) — 三种卸载级别、面板卸载、手动恢复
- [常见问题](docs/faq.md) — 预检失败、与官方防火墙冲突、误报处理、CDN 回源、观察模式等
- [更新日志](docs/changelog.md)

## 工作原理

```
浏览器 ──▶ Nginx ──access_by_lua_file──▶ GmWaf 引擎（Lua，每 worker 内运行，fail-open）
               │                              │ 命中事件落盘 logs/events/*.jsonl
               ▼                              ▼
            站点（PHP / 静态 / 反代）      gmwafd 守护进程（Go，systemd，127.0.0.1:6886）
                                              │ 入库、归属地、站点同步、报表、REST API
                                              ▼
                                        宝塔面板插件（控制台，Vue3）
```

- **引擎**（`engine/`）：在 Nginx 的 `access` 阶段按 Host 识别站点，依次执行 IP 名单、URL 白名单、规则匹配、地区限制、CC 防御与自动封禁；配置指纹变化时各 worker 自行热加载。
- **守护进程**（`gmwafd`）：读取引擎落盘的事件写入 SQLite，提供归属地解析、站点自动同步、访问日志报表与本机 REST API；只监听 `127.0.0.1`，使用随机令牌。
- **面板插件**（`plugin/gmwaf/`）：薄代理 + 控制台。面板登录即鉴权，控制台通过面板转发请求访问守护进程。

服务器上的目录：引擎与数据在 `/www/server/gmwaf/`（`conf/` 配置、`rules/` 规则、`logs/events/` 事件、`data/` 数据库与 IP 库、`run/runtime.json` 心跳、`backup/` 备份），面板插件在 `/www/server/panel/plugin/gmwaf/`。

## 仓库结构

```
install.sh          一键安装脚本（也是离线包内的安装入口）
engine/             Lua 引擎（init.lua / access.lua + lib/，含 worker_init.lua）
rules/              内置规则（7 类 206 条）
deploy/             nginx 片段、install.sh / uninstall.sh / precheck.sh / smoke_live.sh、systemd 单元、默认配置
plugin/gmwaf/       宝塔面板插件壳（info.json、gmwaf_main.py、index.html、install.sh、图标）
tests/run.lua       Lua 单元测试（772 项）
docs/               文档与截图
LICENSE             GPL-3.0
```

守护进程 `gmwafd` 与控制台前端以**编译好的二进制**随发布包提供，源码暂未开源。

## 开源说明

- **开源（GPL-3.0）**：规则引擎 `engine/`、规则库 `rules/`、部署脚本 `deploy/`、安装脚本、面板插件壳、测试与文档。版权所有 © 感梦。
- **免费使用**：守护进程与控制台随发布包免费提供，全部防护功能免费、不设限。
- **Pro 版本**：基于机器绑定授权码的增值功能（品牌阻断页、攻击通知、报表导出、更长数据保留），授权码离线校验、不联网；到期后自动降级为免费版，防护不受影响。授权码通过其它渠道获取，见[控制台使用指南](docs/guide.md#授权与-pro-功能)。

IP 归属地库来自 [ip2region](https://github.com/lionsoul2014/ip2region)（Apache-2.0）。

## 参与开发

规则引擎部分欢迎提交 Pull Request（新规则、误报修复、引擎改进）：

```bash
# 运行 Lua 单元测试（需要 LuaJIT）
mkdir -p conf && cp deploy/defaults/*.json conf/ && echo test > conf/secret && echo 1 > conf/.version
luajit tests/run.lua "$PWD"      # 仓库里没有 IP 库（data/ip2region_v4.xdb）时，地区查找相关用例会跳过
```

提交新规则前请：在「规则管理」中验证正则能被 PCRE 编译；用「模拟攻击」确认攻击请求被拦截、正常请求被放行；补充 `tests/run.lua` 用例。发现误报或希望新增功能请提 Issue，附上「攻击日志」中的详情（命中规则、URI、匹配内容，注意隐去敏感信息）。

## 已知限制

- 同一 Nginx 只能有一个 `access` 阶段的 Lua 钩子，与宝塔网站防火墙、luawaf 等互斥；安装脚本会检测并拒绝安装。
- 控制台目前需要配合宝塔面板使用；独立控制台与转发网关模式在开发计划中。
- 归属地库仅支持 IPv4。
- 暂不包含规则云端更新、多服务器统一管理（攻击通知为 Pro 功能，已支持）。
