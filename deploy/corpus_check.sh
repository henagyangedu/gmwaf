#!/bin/bash
# gmwaf :: deploy/corpus_check.sh  规则回归语料：由 deploy/precheck.sh 通过环境变量 GMWAF_PRECHECK_HOOK 调用
#   参数：<临时实例 URL> <测试密钥> <临时目录>
#   环境：GMWAF_CORPUS_LEVELS  要跑的防御等级（默认 "1 2 3"）；GMWAF_CORPUS_JSON  结果 json 的输出目录（可选）
# 每个等级：改写临时实例的 global.json（防御等级；关闭自动封禁与 CC，否则语料里的攻击请求会把 127.0.0.1 封掉）、
# 更新 .version 让引擎热加载，然后 corpus_run.py 逐条发送 deploy/corpus.json 并按事件日志核对。
# 退出码非 0 = 有应拦截未拦截，或等级 1 / 2 下误拦正常请求。
set -uo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
U=$1; SECRET=$2; T=$3
LEVELS=${GMWAF_CORPUS_LEVELS:-"1 2 3"}
fail=0
echo "[corpus] 开始（等级: $LEVELS）"
for lv in $LEVELS; do
  python3 - "$T/conf/global.json" "$lv" <<'PY'
import json, sys
p, lv = sys.argv[1], int(sys.argv[2])
d = json.load(open(p, encoding='utf-8'))
d['defense_level'] = lv
d.setdefault('auto_ban', {})['enabled'] = False
d.setdefault('cc', {})['enabled'] = False
json.dump(d, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
PY
  echo "$(date +%s).$lv" > "$T/conf/.version"
  sleep 1.5   # 引擎按请求节流（1 秒）检查 .version，下一次请求会先用新配置
  echo "[corpus] 防御等级 $lv"
  out=""
  [ -n "${GMWAF_CORPUS_JSON:-}" ] && out="$GMWAF_CORPUS_JSON/corpus-level-$lv.json"
  if ! python3 "$DIR/corpus_run.py" --url "$U" --secret "$SECRET" --events "$T/events" --level "$lv" ${out:+--json "$out"}; then fail=1; fi
done
# 恢复默认等级，预检后续检查不受影响
python3 - "$T/conf/global.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding='utf-8'))
d['defense_level'] = 2
json.dump(d, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
PY
echo "$(date +%s).x" > "$T/conf/.version"
if [ "$fail" -eq 0 ]; then echo "[corpus] 通过"; else echo "[corpus] 存在失败项"; fi
exit $fail
