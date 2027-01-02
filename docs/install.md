# 安装与升级

GmWaf（感梦nginx防火墙）提供三种安装方式，任选其一。**升级与安装是同一个操作**：再执行一遍即可，配置、规则改动和日志都会保留。

| 方式 | 适用场景 | 是否联网 |
|---|---|---|
| [一键脚本](#方式一一键脚本) | 最省事，推荐 | 需要（Gitee 优先，失败自动切 GitHub） |
| [宝塔面板「导入插件」](#方式二宝塔面板导入插件) | 宝塔用户，习惯在面板里操作 | 只需浏览器能打开面板 |
| [离线包](#方式三离线包) | 服务器不能上网、内网环境 | 不需要 |

## 环境要求

- **系统**：Linux x86_64（amd64）或 arm64（aarch64），使用 systemd，以 root 执行。
- **Web 服务器**：编译了 `ngx_lua`（lua-nginx-module）模块的 Nginx。宝塔面板「软件商店 → Nginx」安装的版本、OpenResty 均可；自己编译的 Nginx 需带 `--add-module=…/lua-nginx-module`。
- **宝塔面板**：可选，7.x ～ 12.x 均可。有面板时自动安装面板插件，控制台在面板里打开；没有面板时只安装引擎与守护进程（见[常见问题](faq.md#没有宝塔面板能用吗)）。
- **依赖命令**：`curl` 或 `wget`、`sha256sum`、`tar`、`python3`（系统自带）。
- **资源**：磁盘约 60 MB；引擎使用约 70 MB Nginx 共享内存；使用地区功能时每个 Nginx worker 另加载约 11 MB 的 IP 库。
- **互斥**：不能与其它占用 Nginx `access` 阶段 Lua 钩子的防火墙同时启用（宝塔网站防火墙、luawaf 等）。安装脚本在写入任何文件之前检查 Nginx 的生效配置（含 include 文件），检测到后拒绝安装并列出冲突的文件与行号。

## 安装脚本做了什么

三种方式最终都执行同一套流程，每一步失败都会中止并恢复原状：

安装开始前先做一次检测：读取 Nginx 的生效配置（主配置加全部 include 文件），已有同类产品（其它 `access` 阶段 Lua 钩子）时直接拒绝安装，不写入任何文件。通过后依次：

1. 把引擎、规则、部署脚本、守护进程释放到 `/www/server/gmwaf`（已存在的配置、日志、数据库不动）。
2. 首次安装写入默认配置：**观察模式**、防御等级 2，并把本机回环地址和各网卡地址加入 IP 白名单（面板、计划任务、本机脚本发出的请求不受防火墙影响）。
3. 记录各站点当前的可用性基线（`backup/baseline_before.txt`）。
4. **预检**：用独立的临时 Nginx 实例加载引擎，验证引擎可加载、规则可编译、能拦截 15 类攻击请求且不误拦正常请求。预检不通过就不会改动任何线上配置。
5. 备份 `nginx.conf` 后，在 `http {` 块中插入 `# >>> gmwaf:begin … # <<< gmwaf:end` 标记区块（幂等，重复执行只替换区块）；`nginx -t` 失败自动恢复原文件。
6. 平滑重载 Nginx（不断连接），检查引擎心跳，再次比对各站点可用性。
7. 安装并启动守护进程 `gmwafd`（systemd 服务，监听 `127.0.0.1:6886`）。守护进程启动后 5 秒内自动同步宝塔站点，之后每 10 分钟同步一次。
8. 检测到宝塔面板时安装面板插件。首次安装、以及只更新了控制台页面的升级都**不需要重启面板**；只有插件主程序有更新时才会重启（约 5～10 秒），脚本会等面板恢复后再结束。

## 方式一：一键脚本

以 root 执行（SSH、服务器控制台、宝塔面板自带的网页终端里都可以）：

```bash
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash
```

脚本会从 Gitee 下载发布包（失败时自动切换 GitHub），用 `SHA256SUMS` 校验后安装。正常输出如下（节选）：

```text
[gmwaf] 已下载 gmwaf 1.6.0（linux/amd64），SHA256 校验通过
[gmwaf] 文件已安装到 /www/server/gmwaf（first，linux/amd64）
[gmwaf] 写入默认配置 conf/global.json
  已加入白名单的本机地址: 10.0.0.12
[gmwaf] 已生成站点可用性基线（10 个域名）
[precheck] 通过
[gmwaf] 已保存原始 nginx.conf → /www/server/gmwaf/backup/nginx.conf.original
nginx.conf 已修补（标记块位于第 29 行附近）
[gmwaf] nginx 已平滑重载
[smoke-live] 通过
[gmwaf] gmwafd 已启动（active），监听 127.0.0.1:6886
[gmwaf] 宝塔面板插件已安装：软件商店 → 已安装 → 感梦nginx防火墙（已打开的面板页面请刷新一次）

[gmwaf] GmWaf 感梦nginx防火墙 1.6.0 安装完成（linux/amd64，first）
      安装目录 /www/server/gmwaf    配置 /www/server/gmwaf/conf    日志 /www/server/gmwaf/logs/events/    状态 /www/server/gmwaf/run/runtime.json
      服务名 gmwafd（systemctl status gmwafd）
      当前为观察模式：命中规则的请求只记录到攻击日志，不拦截（手动加入黑名单的 IP 仍会拦截）
```

可选参数：

```bash
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash -s -- --no-plugin     # 不安装宝塔面板插件
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash -s -- --version 1.6.0 # 安装指定版本（默认最新）
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash -s -- --mirror https://内网镜像/gmwaf   # 指定下载源
curl -fsSL https://gitee.com/lyhcms/gmwaf/raw/master/install.sh | bash -s -- --base /opt/gmwaf           # 指定安装目录
```

`--mirror` 指向的目录下直接存放 `VERSION`、`SHA256SUMS` 和发布包，适合企业内网镜像。环境变量 `GMWAF_NGINX`、`GMWAF_NGINX_CONF`、`GMWAF_WEB_USER` 可分别指定 Nginx 可执行文件、主配置路径和运行用户（非宝塔环境一般能自动识别，无需设置）。

在宝塔面板自带的网页终端里执行也可以：不需要重启面板时直接完成；需要重启时（插件主程序有更新）终端连接会随面板重启断开，面板几秒后自动恢复，这时安装已经完成，重新打开面板即可。

## 方式二：宝塔面板「导入插件」

1. 下载 `gmwaf-panel-plugin-<版本>.zip`（发布页附件，约 15 MB，内含 amd64 / arm64 两种架构的程序，安装时自动选择）。
2. 打开宝塔面板 → **软件商店** → **第三方应用** 页签 → 点击页面顶部提示条右侧的 **「导入插件」**。
3. 选择刚才的 zip 文件，面板会显示插件信息（名称「感梦nginx防火墙」、版本、大小）。
4. 点击 **「确定安装」**。面板会同步执行完整安装（释放文件 → 预检 → 接入 Nginx → 启动守护进程），大约需要 30 秒，请勿关闭窗口。
5. 安装完成后，列表中出现「感梦nginx防火墙」，点击 **「设置」** 打开控制台。

说明：

- 插件包内自带引擎、规则、部署脚本、程序和 IP 库，安装时全部释放到 `/www/server/gmwaf`，释放后自动删除以节省空间。
- 面板只在插件目录存在 `info.json` 时就提示「安装成功」，如果引擎接入失败，具体原因请查看安装输出：`tail -50 /tmp/panelShell.pl`，或重新执行一键脚本查看完整过程。
- 升级时导入新版本的 zip，同样点「确定安装」即可。

## 方式三：离线包

1. 在发布页下载对应架构的 `gmwaf-<版本>-linux-amd64.tar.gz` 或 `…-arm64.tar.gz`（约 10 MB）以及 `SHA256SUMS`。
2. 上传到服务器任意目录，校验并解压：

```bash
sha256sum -c SHA256SUMS --ignore-missing        # 应显示 OK
tar -xzf gmwaf-1.6.0-linux-amd64.tar.gz
cd gmwaf
bash install.sh
```

解压后的目录就是完整的发布包，`install.sh` 检测到自己在包内时直接本地安装，不会访问网络。参数与一键脚本相同。

不确定架构时执行 `uname -m`：`x86_64` 对应 amd64，`aarch64` 对应 arm64。

## 装完如何验证

1. **安装输出**：以 `安装完成` 结尾，中间有 `[precheck] 通过` 和 `[smoke-live] 通过`。
2. **控制台**：宝塔面板 → 软件商店 → 已安装（或「第三方应用」分类）→ 感梦nginx防火墙 → 设置。总览页顶部显示「引擎在线」，右上角能看到当前模式。

![总览](images/dashboard.png)
3. **模拟攻击**：打开「模拟攻击」页，选择站点后点「开始模拟」。观察模式下结果应为「放行（观察）」，攻击日志里出现对应记录；拦截模式下攻击用例应返回 403。

![模拟攻击](images/simulate.png)

4. **命令行**（可选）：

```bash
systemctl status gmwafd                      # 守护进程
cat /www/server/gmwaf/run/runtime.json       # 引擎心跳（workers、请求数、错误数）
/www/server/nginx/sbin/nginx -t | grep gmwaf # 配置检查（宝塔路径；其它环境换成自己的 nginx）
```

5. **从外部验证拦截**：在另一台机器上访问（把域名换成你的）：

```bash
curl -s -o /dev/null -w "%{http_code}\n" "https://www.example.com/?id=1%27%20union%20select%201,2,3--"
```

观察模式返回 `200`（请求被记录到攻击日志），拦截模式返回 `403`。在服务器本机执行是测不出拦截的——本机地址已在白名单中。

6. **切换为拦截模式**：新安装默认是观察模式，建议运行 1～3 天，在「攻击日志」中确认没有被误判的正常请求后，点击总览页横幅上的「切换为拦截模式」。详见[常见问题](faq.md#观察模式和拦截模式有什么区别)。

## 升级

| 安装方式 | 升级操作 |
|---|---|
| 一键脚本 | 重新执行同一条命令 |
| 面板导入 | 下载新版本 zip，在「导入插件」中重新导入并「确定安装」 |
| 离线包 | 解压新版本后执行 `bash install.sh` |

升级会替换引擎、部署脚本和守护进程；规则文件只补充新增的、已有规则保留；`conf/` 下的全部配置、日志和数据库不受影响。升级同样经过预检和 `nginx -t`，升级后 Nginx 会平滑重载一次以加载新引擎。

**升级失败不会影响线上**：预检或 `nginx -t` 不通过时，`nginx.conf` 自动恢复原样，引擎、规则和守护进程也会换回升级前的版本（升级过程中 Nginx 还没有重载，线上一直在运行旧引擎）；新守护进程启动失败时同样会换回旧版本再启动。排查原因后重新执行升级即可。

## 目录与文件

| 路径 | 内容 |
|---|---|
| `/www/server/gmwaf/engine/`、`rules/`、`deploy/` | 引擎、规则、部署脚本 |
| `/www/server/gmwaf/bin/gmwafd` | 守护进程（systemd 服务 `gmwafd`） |
| `/www/server/gmwaf/conf/` | 配置（`global.json`、`sites.json`、黑白名单等），修改后 1 秒内热加载 |
| `/www/server/gmwaf/data/gmwaf.db`、`ip2region_v4.xdb` | 数据库、IP 归属地库 |
| `/www/server/gmwaf/logs/events/`、`run/runtime.json` | 原始事件、引擎心跳 |
| `/www/server/gmwaf/backup/` | `nginx.conf.original`（安装前的原始配置，永久保留）、最近 10 份 `nginx.conf` 备份、站点基线 |
| `/www/server/panel/plugin/gmwaf/` | 宝塔面板插件（控制台） |
