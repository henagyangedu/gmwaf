# -*- coding: utf-8 -*-
"""
GmWaf 授权 / Pro 功能验证脚本（在服务器上用系统 python3 运行，只访问本机 gmwafd，不登录面板）：
  python3 /www/server/gmwaf/deploy/verify_license.py free
  python3 /www/server/gmwaf/deploy/verify_license.py apply <授权码文件>     # 激活后验证 Pro 开关、品牌阻断页、保留上限
  python3 /www/server/gmwaf/deploy/verify_license.py degrade <短期授权码文件>  # 激活一张即将到期的授权，等待到期后校验自动降级
  python3 /www/server/gmwaf/deploy/verify_license.py cleanup                # 移除授权，恢复验证前的 global.json / sites.json / 设置

操作日志里的操作人标记为 verify；验证过程中对配置的改动在 cleanup 阶段原样恢复。
"""
import sys
import os
import re
import json
import time
import hashlib
import http.client

BASE = '/www/server/gmwaf'
CONF = BASE + '/conf'
STATE = '/tmp/gmwaf-test/license.state'
MACHINE_RE = re.compile(r'^GMWAF-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$')
BRAND = {'logo': 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
         'title': 'GmWaf 验证品牌页', 'subtitle': '验证用说明文字', 'contact': 'verify@example.invalid', 'home': '/', 'color': '#2f6fed'}
ok_n = 0
fail_n = 0


def check(name, cond, detail=''):
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print('  ok   %s %s' % (name, detail))
    else:
        fail_n += 1
        print('  FAIL %s %s' % (name, detail))


def call(method, path, body=None):
    token = json.load(open(CONF + '/daemon.json'))['token']
    c = http.client.HTTPConnection('127.0.0.1', 6886, timeout=60)
    headers = {'Authorization': 'Bearer ' + token, 'X-WAF-User': 'verify', 'Content-Type': 'application/json'}
    data = None if body is None else json.dumps(body)
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        j = json.loads(raw.decode('utf-8'))
    except Exception:
        j = {}
    return r.status, j


def sha(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def bump_version():
    # 直接恢复配置文件后更新 .version，让引擎热加载
    open(CONF + '/.version', 'w').write('restore-%d-%d' % (int(time.time()), os.getpid()))


def save_state(st):
    os.makedirs('/tmp/gmwaf-test', exist_ok=True)
    open(STATE, 'w').write(json.dumps(st))


def load_state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {}


def free_checks(tag):
    st, lic = call('GET', '/api/license')
    check('%s: GET /api/license' % tag, st == 200 and lic.get('ok'), '-> HTTP %d' % st)
    d = lic.get('data') or {}
    check('%s: 免费版' % tag, d.get('pro') is False and d.get('edition') == 'free', '-> edition=%s reason=%s' % (d.get('edition'), d.get('reason')))
    check('%s: 机器码格式' % tag, bool(MACHINE_RE.match(d.get('machine_code') or '')), '-> %s' % d.get('machine_code'))
    check('%s: 免费版功能开关全关' % tag, d.get('features') and not any(d['features'].values()))
    _, s = call('GET', '/api/status')
    check('%s: status 带授权信息' % tag, (s.get('data') or {}).get('license', {}).get('pro') is False)
    _, settings = call('GET', '/api/settings')
    settings = settings.get('data') or {}
    # Pro 接口在免费版被拒绝
    st, r = call('PUT', '/api/settings', dict(settings, notify_enabled=True))
    check('%s: 开启通知被拒绝' % tag, st == 400 and 'Pro' in r.get('msg', ''), '-> HTTP %d %s' % (st, r.get('msg', '')))
    st, r = call('PUT', '/api/settings', dict(settings, retention_attack_days=settings.get('retention_attack_days', 30) + 60))
    check('%s: 超长保留被拒绝' % tag, st == 400 and '免费版最多' in r.get('msg', ''), '-> HTTP %d %s' % (st, r.get('msg', '')))
    st, r = call('POST', '/api/notify/test')
    check('%s: 测试通知被拒绝' % tag, st == 403, '-> HTTP %d' % st)
    st, r = call('GET', '/api/report/export?days=7')
    check('%s: 报表导出被拒绝' % tag, st == 403, '-> HTTP %d' % st)
    _, g = call('GET', '/api/global')
    g = g.get('data') or {}
    before = (sha(CONF + '/global.json'), sha(CONF + '/sites.json'))
    st, r = call('PUT', '/api/global', dict(g, block=dict(g.get('block') or {}, type='brand', brand=BRAND)))
    check('%s: 全局品牌阻断页被拒绝' % tag, st == 403 and '品牌阻断页' in r.get('msg', ''), '-> HTTP %d %s' % (st, r.get('msg', '')))
    _, sf = call('GET', '/api/sites')
    sf = sf.get('data') or {'sites': []}
    if sf.get('sites'):
        sites = [dict(x) for x in sf['sites']]
        sites[0] = dict(sites[0], block_type='brand')
        st, r = call('PUT', '/api/sites', dict(sf, sites=sites))
        check('%s: 站点品牌阻断页被拒绝' % tag, st == 403 and '品牌阻断页' in r.get('msg', ''), '-> HTTP %d %s' % (st, r.get('msg', '')))
    else:
        check('%s: 站点品牌阻断页被拒绝' % tag, True, '(无站点，跳过)')
    after = (sha(CONF + '/global.json'), sha(CONF + '/sites.json'))
    check('%s: 配置文件未被改动' % tag, before == after)


def phase_free():
    print('== 免费版')
    state = {'global_sha': sha(CONF + '/global.json'), 'sites_sha': sha(CONF + '/sites.json')}
    os.makedirs('/tmp/gmwaf-test', exist_ok=True)
    open('/tmp/gmwaf-test/global.before.json', 'wb').write(open(CONF + '/global.json', 'rb').read())
    open('/tmp/gmwaf-test/sites.before.json', 'wb').write(open(CONF + '/sites.json', 'rb').read())
    _, settings = call('GET', '/api/settings')
    state['settings'] = settings.get('data') or {}
    save_state(state)
    free_checks('free')
    # 空授权码 / 乱码被拒绝，状态不变
    st, r = call('POST', '/api/license/apply', {'code': 'not-a-license'})
    check('乱码授权码被拒绝', st == 400, '-> HTTP %d %s' % (st, r.get('msg', '')))
    st, r = call('POST', '/api/license/apply', {'code': ''})
    check('空授权码被拒绝', st == 400, '-> HTTP %d %s' % (st, r.get('msg', '')))
    check('没有写入授权文件', not os.path.exists(CONF + '/license.json'))


def phase_apply(code_file):
    print('== 激活授权')
    code = open(code_file).read().strip()
    st, r = call('POST', '/api/license/apply', {'code': code})
    d = r.get('data') or {}
    check('激活成功', st == 200 and d.get('pro') is True, '-> HTTP %d %s edition=%s plan=%s to=%s exp=%s' % (st, r.get('msg', ''), d.get('edition'), d.get('plan_name'), d.get('licensed_to'), d.get('expires')))
    if not d.get('pro'):
        return
    check('功能开关全开', d.get('features') and all(d['features'].values()), '-> %s' % d.get('features'))
    check('授权文件权限 0600', oct(os.stat(CONF + '/license.json').st_mode & 0o777) == '0o600', '-> %s' % oct(os.stat(CONF + '/license.json').st_mode & 0o777))
    # 保留上限放宽
    state = load_state()
    _, settings = call('GET', '/api/settings')
    settings = settings.get('data') or {}
    st, r = call('PUT', '/api/settings', dict(settings, retention_attack_days=60))
    check('Pro 可设更长保留', st == 200, '-> HTTP %d %s' % (st, r.get('msg', '')))
    # 全局品牌阻断页
    _, g = call('GET', '/api/global')
    g = g.get('data') or {}
    st, r = call('PUT', '/api/global', dict(g, block=dict(g.get('block') or {}, type='brand', brand=BRAND)))
    check('Pro 可启用全局品牌阻断页', st == 200, '-> HTTP %d %s' % (st, r.get('msg', '')))
    _, sf = call('GET', '/api/sites')
    sf = sf.get('data') or {'sites': []}
    if st == 200 and sf.get('sites'):
        time.sleep(2)  # 等待引擎热加载
        site = sf['sites'][0]
        st, r = call('POST', '/api/simulate', {'site': site['name'], 'payloads': [
            {'id': 'v-sqli', 'name': 'SQL注入', 'method': 'GET', 'path': '/?id=1%27%20union%20select', 'expect': 'block'}]})
        res = ((r.get('data') or {}).get('results') or [{}])[0]
        check('拦截返回品牌阻断页', res.get('status') == 403 and BRAND['title'] in (res.get('snippet') or ''), '-> status=%s snippet=%s' % (res.get('status'), (res.get('snippet') or '')[:120].replace('\n', ' ')))
    # 清理验证产生的攻击日志（操作人 verify 的模拟请求）
    st, r = call('POST', '/api/license/refresh')
    check('刷新校验', st == 200 and (r.get('data') or {}).get('pro') is True)
    print('  提示: 全局阻断页已改为品牌页用于验证，cleanup 阶段恢复')


def phase_degrade(code_file):
    print('== 到期降级')
    code = open(code_file).read().strip()
    st, r = call('POST', '/api/license/apply', {'code': code})
    d = r.get('data') or {}
    check('短期授权激活', st == 200 and d.get('pro') is True and d.get('plan') == 'year', '-> HTTP %d %s days_left=%s' % (st, r.get('msg', ''), d.get('days_left')))
    if not d.get('pro'):
        return
    # 开启 Pro 功能：通知开关 + 超长保留 + 品牌阻断页（apply 阶段已设置）
    _, settings = call('GET', '/api/settings')
    settings = settings.get('data') or {}
    st, r = call('PUT', '/api/settings', dict(settings, notify_enabled=True, retention_traffic_days=900))
    check('Pro 开启通知与长保留', st == 200, '-> HTTP %d %s' % (st, r.get('msg', '')))
    print('  等待授权到期（最多 5 分钟）…')
    deadline = time.time() + 300
    while time.time() < deadline:
        time.sleep(10)
        st, r = call('POST', '/api/license/refresh')
        d = r.get('data') or {}
        if d.get('pro') is False:
            break
    check('到期后降级为免费版', d.get('pro') is False and '到期' in (d.get('reason') or ''), '-> reason=%s' % d.get('reason'))
    _, g = call('GET', '/api/global')
    b = (g.get('data') or {}).get('block') or {}
    check('品牌阻断页回落为 html（内容保留）', b.get('type') == 'html' and (b.get('brand') or {}).get('title') == BRAND['title'], '-> type=%s' % b.get('type'))
    _, settings = call('GET', '/api/settings')
    s = settings.get('data') or {}
    check('通知已关闭', s.get('notify_enabled') is False)
    check('保留天数收敛到免费上限', s.get('retention_traffic_days') == 365 and s.get('retention_attack_days') == 30, '-> attack=%s traffic=%s' % (s.get('retention_attack_days'), s.get('retention_traffic_days')))
    st, r = call('GET', '/api/op_logs?page=1&size=20')
    rows = (r.get('data') or {}).get('rows') or []
    check('写入"授权失效"操作日志', any(x.get('action') == '授权失效' for x in rows))
    free_checks('degraded')


def phase_cleanup():
    print('== 清理')
    state = load_state()
    call('DELETE', '/api/license')
    if os.path.exists(CONF + '/license.json'):
        check('移除授权文件', False, '-> 仍存在')
    else:
        check('移除授权文件', True)
    # 恢复配置（逐字节）
    for name in ('global', 'sites'):
        src = '/tmp/gmwaf-test/%s.before.json' % name
        if os.path.exists(src):
            open('%s/%s.json' % (CONF, name), 'wb').write(open(src, 'rb').read())
    bump_version()
    check('global.json 已恢复', sha(CONF + '/global.json') == state.get('global_sha'))
    check('sites.json 已恢复', sha(CONF + '/sites.json') == state.get('sites_sha'))
    if state.get('settings'):
        st, r = call('PUT', '/api/settings', state['settings'])
        check('系统设置已恢复', st == 200, '-> HTTP %d %s' % (st, r.get('msg', '')))
    time.sleep(1)
    _, lic = call('GET', '/api/license')
    d = lic.get('data') or {}
    check('当前为免费版', d.get('pro') is False, '-> reason=%s' % d.get('reason'))


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else 'free'
    if phase == 'free':
        phase_free()
    elif phase == 'apply':
        phase_apply(sys.argv[2])
    elif phase == 'degrade':
        phase_degrade(sys.argv[2])
    elif phase == 'cleanup':
        phase_cleanup()
    else:
        print('用法: verify_license.py free | apply <授权码文件> | degrade <短期授权码文件> | cleanup')
        sys.exit(2)
    print('\n%d 项通过, %d 项失败' % (ok_n, fail_n))
    sys.exit(0 if fail_n == 0 else 1)


if __name__ == '__main__':
    main()
