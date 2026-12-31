# -*- coding: utf-8 -*-
"""
GmWaf 开放时间的外部验证辅助（在服务器上以 root 运行，由外部机器分阶段调用）：
    python3 verify_schedule_ext.py reject            # 第一个有域名的已启用站点 → 本站单独设置：全天关闭，处置 = 拒绝（503 提示页）
    python3 verify_schedule_ext.py block             # 同上，处置 = 阻断（连接直接断开）
    python3 verify_schedule_ext.py exempt <IP>       # 处置 = 拒绝，并把 <IP> 加为本站例外 IP
    python3 verify_schedule_ext.py restore           # 恢复 global.json、sites.json
只改这一个站点的开放时间设置，其余站点不受影响；备份保存在 /tmp/gmwaf-schedule-ext.json，restore 后删除。
"""
import json
import sys
import time
import urllib.error
import urllib.request

BASE = '/www/server/gmwaf'
API = 'http://127.0.0.1:6886/api'
STATE = '/tmp/gmwaf-schedule-ext.json'
# "关闭"的计划：每天只在 03:00 开放一小时（守护进程要求启用时至少有一个开放小时；验证在白天执行，此时必然是关闭状态）
ROW3 = '0' * 3 + '1' + '0' * 20


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else ''
    token = json.load(open(BASE + '/conf/daemon.json'))['token']

    def api(method, ep, data=None):
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(API + '/' + ep, data=body, method=method,
                                    headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                return json.loads(e.read())
            except Exception:
                return {'ok': False, 'msg': 'HTTP %s' % e.code}

    if phase == 'restore':
        st = json.load(open(STATE))
        r1 = api('PUT', 'global', st['global'])
        r2 = api('PUT', 'sites', st['sites'])
        import os
        os.remove(STATE)
        print('restore global=%s sites=%s' % (r1.get('ok'), r2.get('ok')))
        return 0

    if phase == 'reject':
        g = api('GET', 'global')['data']
        sf = api('GET', 'sites')['data']
        site = next(s for s in sf['sites'] if s.get('enabled', True) and s.get('hosts'))
        json.dump({'global': g, 'sites': sf, 'site': site['name']}, open(STATE, 'w'))
    st = json.load(open(STATE))
    g = json.loads(json.dumps(st['global']))
    sf = json.loads(json.dumps(st['sites']))
    g['actions'] = dict(g.get('actions') or {})
    g['actions']['schedule'] = 'block' if phase == 'block' else 'reject'
    for s in sf['sites']:
        if s['name'] == st['site']:
            s['schedule_mode'] = 'custom'
            s['schedule'] = {'enabled': True, 'tz_offset': 480, 'week': [ROW3] * 7,
                             'holidays': {'enabled': True, 'follow_makeup': True, 'closed': [], 'open': [], 'overrides': {}},
                             'notice': {'title': '', 'subtitle': '', 'contact': '外部验证：如需协助请联系管理员', 'html': ''},
                             'exempt': [{'ip': sys.argv[2], 'note': '外部验证', 'expire': 0}] if phase == 'exempt' else []}
    r1 = api('PUT', 'global', g)
    r2 = api('PUT', 'sites', sf)
    assert r1.get('ok') and r2.get('ok'), (r1, r2)
    time.sleep(1.8)
    print('%s site=%s action=%s' % (phase, st['site'], g['actions']['schedule']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
