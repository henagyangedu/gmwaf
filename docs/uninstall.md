# 卸载

GmWaf 的卸载分三个层次，按需选择。任何一种都会先移除 `nginx.conf` 中的标记区块、通过 `nginx -t` 后平滑重载 Nginx，并停止、删除守护进程服务 `gmwafd`。站点配置文件自始至终不会被改动。

| 命令 | 移除 nginx 区块与守护进程 | 保留 `/www/server/gmwaf`（配置、日志、数据库） | 移除宝塔面板插件 |
|---|---|---|---|
| `bash /www/server/gmwaf/deploy/uninstall.sh` | ✓ | ✓（之后可原样装回） | ✗ |
| `bash /www/server/gmwaf/deploy/uninstall.sh --purge` | ✓ | ✗ | ✗ |
| `bash /www/server/gmwaf/deploy/uninstall.sh --full` | ✓ | ✗ | ✓（并重启面板；在面板的网页终端里执行时不重启） |

```bash
# 1. 临时停用：保留配置和数据，重新执行安装命令即可恢复
bash /www/server/gmwaf/deploy/uninstall.sh

# 2. 彻底卸载，但保留面板插件（之后仍可在面板里重新导入）
bash /www/server/gmwaf/deploy/uninstall.sh --purge

# 3. 彻底卸载，连面板插件一起删除
bash /www/server/gmwaf/deploy/uninstall.sh --full
```

常用参数：`--no-reload` 只改配置不重载 Nginx（稍后自行执行 `nginx -s reload`）。

## 在宝塔面板里卸载

软件商店 → 第三方应用 → 感梦nginx防火墙 → 「卸载」。面板会执行插件的卸载脚本，效果等同于第 1 种（保留 `/www/server/gmwaf`），之后删除插件目录。如需彻底清理，再到命令行执行：

```bash
rm -rf /www/server/gmwaf
```

## 卸载后 nginx.conf 会变成什么样

安装脚本只做两件事：在 `http {` 块开头插入 `# >>> gmwaf:begin` 到 `# <<< gmwaf:end` 之间的几行；卸载时把这几行原样删掉。卸载后的 `nginx.conf` 与安装前**逐字节一致**。

如果不放心，可以对照安装前自动保存的原始文件：

```bash
diff /www/server/gmwaf/backup/nginx.conf.original /www/server/nginx/conf/nginx.conf   # 没有输出即一致
```

（非宝塔环境把第二个路径换成自己的 `nginx.conf`；`nginx -V 2>&1 | grep conf-path` 可以查看路径。）

## 手动恢复（极少用到）

安装和升级过程中 `nginx -t` 一旦失败就会自动恢复原文件，正常情况下不需要手动处理。如果因为其它原因需要手动恢复：

```bash
cp /www/server/nginx/conf/nginx.conf /root/nginx.conf.bak                 # 先备份当前文件
cp /www/server/gmwaf/backup/nginx.conf.original /www/server/nginx/conf/nginx.conf
/www/server/nginx/sbin/nginx -t && /www/server/nginx/sbin/nginx -s reload  # 检查通过后重载
```

也可以直接删除 `nginx.conf` 里 `# >>> gmwaf:begin` 到 `# <<< gmwaf:end` 之间的内容（包含这两行），再 `nginx -t && nginx -s reload`。

## 卸载后残留

- `/tmp/gmwaf-precheck.*`、`/tmp/gmwaf-install.*`：安装过程中的临时目录，脚本结束时会自动删除，残留的可直接删掉。
- 各站点的 Nginx 错误日志中可能留有 `[gmwaf]` 开头的历史记录，无需处理。
- 系统防火墙、宝塔面板本身的设置不会被 GmWaf 修改，无需恢复。
