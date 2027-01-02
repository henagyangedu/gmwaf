# -*- coding: utf-8 -*-
"""线上真实一键升级验证（在服务器上执行，经 ssh 以 stdin 传入）：本机 HTTP 镜像 + force 升级到同版本，轮询到结束并核对结果"""
import json, subprocess, sys, time, urllib.request, urllib.error

BASE = '/www/server/gmwaf'
TOKEN = json.load(open(BASE + '/conf/daemon.json'))['token']
U = 'http://127.0.0.1:6886/api'
MIRROR = 'http://127.0.0.1:18988'


def api(ep, method='GET', data=None, timeout=20):
    # 接口统一返回 {ok, data, msg}，这里只取 data；POST 必须带请求体（空对象），否则 405
    req = urllib.request.Request(U + '/' + ep, method=method, headers={'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'})
    body = json.dumps(data if data is not None else {}).encode()
    with urllib.request.urlopen(req, body, timeout=timeout) as r:
        return json.loads(r.read())['data']


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def put_mirror(m):
    st = api('settings')
    st['upgrade_mirror'] = m
    api('settings', 'PUT', st)


pid0, ver0 = sh('systemctl show -p MainPID --value gmwafd'), open(BASE + '/VERSION').read().strip()
md5_0 = sh('md5sum /www/server/nginx/conf/nginx.conf | cut -c1-8')
print('before: pid=%s VERSION=%s nginx.conf=%s' % (pid0, ver0, md5_0))
put_mirror(MIRROR)
try:
    info = api('upgrade/check', 'POST', {})
    print('check via mirror: latest=%s downgrade=%s has_update=%s' % (info['latest'].get('version'), info['latest'].get('downgrade'), info['has_update']))
    try:
        api('upgrade/start', 'POST', {})
        print('UNEXPECTED: start without force allowed')
        sys.exit(1)
    except urllib.error.HTTPError as e:
        print('start without force -> %s %s' % (e.code, json.loads(e.read()).get('msg')))
    r = api('upgrade/start', 'POST', {'force': True})
    print('start: %s -> %s' % (r.get('started'), r.get('version')))
    t0 = time.time()
    errors = 0
    while True:
        time.sleep(3)
        try:
            info = api('upgrade', timeout=10)
            errors = 0
        except Exception as ex:
            errors += 1
            print('  daemon unreachable (%s) %ds' % (type(ex).__name__, int(time.time() - t0)))
            if errors > 40:
                sys.exit('daemon did not come back')
            continue
        run = info.get('run') or {}
        log = info.get('log') or []
        print('  %3ds running=%s log_lines=%d last=%s' % (int(time.time() - t0), info['running'], len(log), (log[-1][:70] if log else '-')))
        if not info['running']:
            break
        if time.time() - t0 > 420:
            sys.exit('upgrade still running after 7 min')
    print('result: rc=%s version=%s started=%s finished=%s elapsed=%ds' % (run.get('rc'), run.get('version'), run.get('started_at'), run.get('finished_at'), int((run.get('finished_at') or time.time()) - run.get('started_at', time.time()))))
    print('--- log tail:')
    for l in log[-14:]:
        print('   ' + l)
    pid1, ver1 = sh('systemctl show -p MainPID --value gmwafd'), open(BASE + '/VERSION').read().strip()
    md5_1 = sh('md5sum /www/server/nginx/conf/nginx.conf | cut -c1-8')
    print('after: pid=%s VERSION=%s daemon=%s nginx.conf=%s active=%s' % (pid1, ver1, sh(BASE + '/bin/gmwafd -v'), md5_1, sh('systemctl is-active gmwafd')))
    ok = run.get('rc') == 0 and ver1 == '1.7.0' and pid1 != pid0 and md5_1 == md5_0
    info = api('upgrade')
    print('current reported by daemon: %s' % info.get('current'))
    print('UPGRADE TEST %s' % ('PASSED' if ok else 'FAILED'))
finally:
    put_mirror('')
    st = api('settings')
    print('mirror reset to %r' % st.get('upgrade_mirror', ''))
