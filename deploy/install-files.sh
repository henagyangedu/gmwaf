# gmwaf :: deploy/install-files.sh  把发布包的内容安装到 $BASE（供一键安装脚本与宝塔插件 install.sh 引用，不是独立脚本）
#
# 用法：先设置 BASE，再 source 本文件，然后调用
#   gmwaf_install_tree <源目录> <first|upgrade> [arch]
# 源目录是离线包根目录或插件包的 payload/，包含 engine/ rules/ deploy/ bin/ data/，以及可选的 plugin/
#   first   : 全部复制
#   upgrade : 引擎、部署脚本、规则、守护进程更新到新版本（守护进程放到 bin/gmwafd.new，由 install-daemon.sh 原子替换后重启，
#             运行中的进程不能被直接覆盖）。用户对内置规则的改动自 1.6.0 起保存在 conf/rules-overlay.json，
#             规则文件始终是出厂内容；升级前先用新守护进程把旧版本直接改在规则文件里的改动迁移到覆盖层
#             （迁移失败则退回旧做法：只补充新文件、保留已有规则文件与出厂副本，不写覆盖层标记）。
#   任何情况下 conf/（配置）、data/gmwaf.db、logs/、run/、backup/ 都不动；升级时保留已安装的 rules/holidays.json（日历可能在线更新过）。
# 面板"导入插件"后文件权限是 600，而 nginx 运行用户需要读取引擎文件，所以这里统一修正权限。
# 升级时会先把当前的引擎、规则、部署脚本和守护进程备份到 $BASE/backup/prev/：随后 deploy/install.sh 预检或
# 修补 nginx.conf 失败时，调用方执行 gmwaf_rollback_tree 恢复，保证磁盘上始终是已验证可用的版本
# （否则下一次 nginx 重载会加载这个没通过预检的引擎）。
type log >/dev/null 2>&1 || log() { echo "[gmwaf] $*"; }

# 规则覆盖层的迁移标记：升级过程中创建、回滚时删除（旧版本守护进程不认识覆盖层，规则改动还在规则文件里）
GMWAF_OVERLAY_FRESH=0

# 用新版本的守护进程把旧版本直接改在 rules/<分类>.json 里的改动迁移到 conf/rules-overlay.json。
# 返回 0 成功；1 迁移程序无法运行（调用方退回旧做法）
gmwaf_migrate_rule_edits() {
  local bin=$1
  [ -d "$BASE/rules" ] && [ -d "$BASE/rules-orig" ] || return 0
  [ -f "$BASE/conf/rules-overlay.json" ] && return 0
  if "$bin" rules-overlay --base "$BASE" 2>/dev/null; then
    GMWAF_OVERLAY_FRESH=1
    return 0
  fi
  return 1
}

gmwaf_install_tree() {
  local src=$1 mode=$2 arch=${3:-} f bin d name migrated=1
  case "$(uname -m)" in x86_64|amd64) arch=${arch:-amd64} ;; aarch64|arm64) arch=${arch:-arm64} ;; *) arch=${arch:-$(uname -m)} ;; esac
  mkdir -p "$BASE"/bin "$BASE/data" "$BASE/conf" "$BASE/logs/events" "$BASE/run" "$BASE/backup"
  # 安装目录本身要能被 Nginx worker（www）进入；之前一次安装若是在 umask 027 / 077 下执行的，这里会是 750 / 700
  chmod 755 "$BASE"
  bin="$src/bin/gmwafd_linux_$arch"
  [ -f "$bin" ] || bin="$src/bin/gmwafd"
  if [ "$mode" != "first" ] && [ -d "$BASE/engine" ]; then
    rm -rf "$BASE/backup/prev"; mkdir -p "$BASE/backup/prev"
    cp -a "$BASE/engine" "$BASE/deploy" "$BASE/rules" "$BASE/backup/prev/"
    [ -d "$BASE/rules-orig" ] && cp -a "$BASE/rules-orig" "$BASE/backup/prev/"
    [ -f "$BASE/bin/gmwafd" ] && cp -a "$BASE/bin/gmwafd" "$BASE/backup/prev/gmwafd"
    # 迁移必须在 rules/ 与 rules-orig/ 被替换之前做（用包里的新守护进程执行；包内文件是 644，先给执行位）
    if [ -f "$bin" ]; then
      cp -f "$bin" "$BASE/bin/gmwafd.new"; chmod 755 "$BASE/bin/gmwafd.new"
      if gmwaf_migrate_rule_edits "$BASE/bin/gmwafd.new"; then
        migrated=1
        [ "$GMWAF_OVERLAY_FRESH" = 1 ] && : > "$BASE/backup/prev/.overlay-fresh"
      else
        migrated=0
        log "警告：规则改动迁移程序无法运行，本次保留已有规则文件与出厂副本（只补充新文件）"
      fi
    else
      migrated=0
    fi
    true
  fi
  # 引擎与部署脚本整目录覆盖（旧文件残留无害：模块按名称加载）；运行中的 nginx 只在重载时才读取这些文件
  cp -a "$src/engine/." "$BASE/engine/"
  cp -a "$src/deploy/." "$BASE/deploy/"
  if [ "$mode" = "first" ] || [ ! -d "$BASE/rules" ]; then
    cp -a "$src/rules/." "$BASE/rules/"
    rm -rf "$BASE/rules-orig"; cp -a "$src/rules" "$BASE/rules-orig"
  elif [ "$migrated" = 1 ]; then
    # 规则文件整体更新到新版本（用户的改动已在覆盖层里）。已安装的 holidays.json 保留（日历可能在线更新过）
    for f in "$src"/rules/*; do
      [ -f "$f" ] || continue
      name=$(basename "$f")
      [ "$name" = holidays.json ] && [ -f "$BASE/rules/$name" ] && continue
      cp -a "$f" "$BASE/rules/$name"
    done
    # 规则出厂副本（预检编译检查的数据来源）跟随当前版本
    rm -rf "$BASE/rules-orig"; cp -a "$src/rules" "$BASE/rules-orig"
  else
    # 迁移程序跑不起来：退回 1.6 之前的做法 —— 只补充新文件，已有规则文件与出厂副本都不动，
    # 也不写覆盖层标记，守护进程启动后会再尝试迁移（此时对比的仍是旧出厂副本，结果正确）
    for f in "$src"/rules/*; do
      [ -f "$f" ] || continue
      [ -f "$BASE/rules/$(basename "$f")" ] || cp -a "$f" "$BASE/rules/"
    done
    true
  fi
  if [ -f "$bin" ]; then
    if [ "$mode" = "first" ] || [ ! -f "$BASE/bin/gmwafd" ]; then cp -f "$bin" "$BASE/bin/gmwafd"; else cp -f "$bin" "$BASE/bin/gmwafd.new"; fi
  fi
  if [ ! -s "$BASE/data/ip2region_v4.xdb" ] && ls "$src"/data/*.xdb >/dev/null 2>&1; then
    cp -f "$src"/data/*.xdb "$BASE/data/"
  fi
  # 面板插件目录是发布包的原样副本：整个替换，旧版本带哈希名的静态资源不会越积越多
  if [ -d "$src/plugin" ]; then rm -rf "$BASE/plugin"; mkdir -p "$BASE/plugin"; cp -a "$src/plugin/." "$BASE/plugin/"; fi
  # 版本号文件随包安装，方便在服务器上直接查看已装版本（插件包的 payload/ 里没有则跳过）
  [ -f "$src/VERSION" ] && cp -f "$src/VERSION" "$BASE/VERSION" && chmod 644 "$BASE/VERSION"
  for d in engine deploy rules rules-orig bin plugin; do
    [ -d "$BASE/$d" ] || continue
    chown -R root:root "$BASE/$d" 2>/dev/null || true
    find "$BASE/$d" -type f -exec chmod 644 {} \;
    find "$BASE/$d" -type d -exec chmod 755 {} \;
  done
  find "$BASE/deploy" -name '*.sh' -exec chmod 755 {} \;
  chmod 755 "$BASE/bin/gmwafd" "$BASE/bin/gmwafd.new" 2>/dev/null || true
  chmod 644 "$BASE"/data/*.xdb 2>/dev/null || true
}

# 升级失败时恢复到升级前的引擎、规则、部署脚本与守护进程（备份由 gmwaf_install_tree 创建）。
# nginx.conf 由 deploy/install.sh 自行回滚；升级过程中 Nginx 尚未重载，恢复文件后线上仍运行旧引擎。
# 本次升级新建的覆盖层一并删除：旧守护进程不认识它，而用户的规则改动仍在恢复回来的规则文件里。
gmwaf_rollback_tree() {
  [ -d "$BASE/backup/prev/engine" ] || return 0
  rm -rf "$BASE/engine" "$BASE/deploy" "$BASE/rules" "$BASE/rules-orig"
  cp -a "$BASE/backup/prev/engine" "$BASE/backup/prev/deploy" "$BASE/backup/prev/rules" "$BASE/"
  [ -d "$BASE/backup/prev/rules-orig" ] && cp -a "$BASE/backup/prev/rules-orig" "$BASE/"
  if [ -f "$BASE/backup/prev/.overlay-fresh" ] || [ "$GMWAF_OVERLAY_FRESH" = 1 ]; then
    rm -f "$BASE/conf/rules-overlay.json"
  fi
  if [ -f "$BASE/backup/prev/gmwafd" ]; then
    rm -f "$BASE/bin/gmwafd.new"; cp -a "$BASE/backup/prev/gmwafd" "$BASE/bin/gmwafd"
  fi
  for d in engine deploy rules rules-orig bin; do
    [ -d "$BASE/$d" ] || continue
    find "$BASE/$d" -type f -exec chmod 644 {} \;
    find "$BASE/$d" -type d -exec chmod 755 {} \;
  done
  find "$BASE/deploy" -name '*.sh' -exec chmod 755 {} \;
  chmod 755 "$BASE/bin/gmwafd" 2>/dev/null || true
  rm -rf "$BASE/backup/prev"
  log "已恢复到升级前的引擎、规则和守护进程"
}
