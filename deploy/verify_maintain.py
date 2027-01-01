# -*- coding: utf-8 -*-
"""
GmWaf 停机维护功能的服务端验证（在服务器上用面板自带 Python 运行）：
  cd /www/server/panel && /www/server/panel/pyenv/bin/python3 /www/server/gmwaf/deploy/verify_maintain.py

临时添加一个测试站点（Host 为 maintain-verify.invalid，不对应任何宝塔站点，不影响真实业务），
通过 127.0.0.1:80 带该 Host 发请求，验证：
  1. 站点设为停机维护 → 503 维护页 + Retry-After（剩余秒数）+ Cache-Control: no-store
  2. 证书验证目录 /.well-known/acme-challenge/ 不受维护影响
  3. 全局维护页文案（标题 / 联系方式 / 自定义 HTML）生效
  4. 全局「维护放行 IP」放行
  5. 未设置截止时间：Retry-After 600、页面显示"恢复时间待定"
  6. 截止时间已过：自动回落为全局模式
  7. 站点切为观察模式后不再返回维护页
结束后原样写回站点列表与全局配置（中途失败也会在 finally 里恢复）。
运行后请执行 purge_test_logs.py 清理本次产生的操作日志（操作人为 verify）。
"""
import sys
import os
import json
import time
import http.client

os.chdir('/www/server/panel')
sys.path.insert(0, '/www/server/panel')
sys.path.insert(0, '/www/server/panel/class')

TOKEN = 'sw-verify-%d' % int(time.time())
TEST_SITE = 'zz-verify-maintain'
TEST_HOST = 'maintain-verify.invalid'
UA = 'GmWaf-MaintainVerify'
RELOAD_WAIT = 2.5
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


def api(c, H, ep, method='GET', data=None):
    form = {'ep': ep, 'method': method}
    if data is not None:
        form['data'] = json.dumps(data)
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data=form)
    return json.loads(r.data)


def http_get(path, extra=None):
    conn = http.client.HTTPConnection('127.0.0.1', 80, timeout=10)
    h = {'Host': TEST_HOST, 'User-Agent': UA}
    if extra:
        h.update(extra)
    try:
        conn.request('GET', path, headers=h)
        r = conn.getresponse()
        body = r.read().decode('utf-8', 'ignore')
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), body
    finally:
        conn.close()


def main():
    import BTPanel
    app = BTPanel.app
    app.config['TESTING'] = True
    c = app.test_client()
    with c.session_transaction() as s:
        s['login'] = True
        s['username'] = 'verify'
        s['uid'] = 1
        s['request_token_head'] = TOKEN
    H = {'x-http-token': TOKEN}

    print('== 0. 读取当前配置')
    j = api(c, H, 'global')
    if not j.get('ok'):
        print('无法读取全局配置: %s' % j)
        return 1
    g0 = j['data']
    j = api(c, H, 'sites')
    sites0 = j['data']['sites']
    names0 = [s['name'] for s in sites0]
    if TEST_SITE in names0:
        print('测试站点 %s 已存在，请先清理' % TEST_SITE)
        return 1
    wl = api(c, H, 'ip_lists/whitelist')
    n_wl = len(((wl.get('data') or {}).get('items')) or []) if wl.get('ok') else -1
    print('  全局模式=%s 站点 %d 个；IP 白名单 %d 条' % (g0.get('mode'), len(sites0), n_wl))

    temp = {'name': TEST_SITE, 'hosts': [TEST_HOST], 'enabled': True, 'defense_level': 0, 'rules': {}, 'ps': '验证脚本临时站点',
            'mode': 'maintain', 'maintain_until': int(time.time()) + 180}
    force = {}
    try:
        print('== 1. 停机维护返回 503 维护页')
        j = api(c, H, 'sites', 'PUT', {'version': 1, 'sites': sites0 + [temp]})
        check('写入测试站点（停机维护，3 分钟后恢复）', j.get('ok') is True, '' if j.get('ok') else str(j)[:160])
        if not j.get('ok'):
            return 1
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/')
        if st != 503:
            # 本机在 IP 白名单里时维护页不会返回；带测试密钥头强制走完检测流程
            try:
                secret = open('/www/server/gmwaf/conf/secret').read().strip()
                force = {'X-GmWaf-Test': secret}
                print('  本机在 IP 白名单中，改用测试密钥头')
                st, hd, body = http_get('/', force)
            except Exception as ex:
                print('  读取测试密钥失败: %s' % ex)
        check('GET / -> 503', st == 503, '-> %s' % st)
        check('默认维护页标题', '系统停机维护中' in body, '-> %d bytes' % len(body))
        check('Cache-Control: no-store', 'no-store' in hd.get('cache-control', ''), '-> %s' % hd.get('cache-control'))
        ra = hd.get('retry-after', '')
        check('Retry-After = 剩余秒数', ra.isdigit() and 1 <= int(ra) <= 180, '-> %s' % ra)
        check('预计恢复时间', '预计恢复' in body, '')

        print('== 2. 证书验证目录不受影响')
        st2, hd2, body2 = http_get('/.well-known/acme-challenge/verify', force)
        check('GET /.well-known/acme-challenge/... 不是 503', st2 != 503, '-> %s' % st2)

        print('== 3. 全局维护页文案')
        g = json.loads(json.dumps(g0))
        g.setdefault('maintain', {}).setdefault('notice', {}).update({'title': 'VERIFY-MAINTAIN-TITLE', 'contact': 'VERIFY-CONTACT-1'})
        j = api(c, H, 'global', 'PUT', g)
        check('写入标题 / 联系方式', j.get('ok') is True, '' if j.get('ok') else str(j)[:160])
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/', force)
        check('页面显示自定义标题', st == 503 and 'VERIFY-MAINTAIN-TITLE' in body, '-> %s' % st)
        check('页面显示联系方式', 'VERIFY-CONTACT-1' in body, '')
        g = json.loads(json.dumps(g0))
        g.setdefault('maintain', {}).setdefault('notice', {})['html'] = '<!DOCTYPE html><html><body><h1>{TITLE}</h1><p>{HOST}|{NEXT}|{IP}</p></body></html>'
        g['maintain']['notice']['title'] = 'VERIFY-HTML-TITLE'
        j = api(c, H, 'global', 'PUT', g)
        if j.get('ok'):
            time.sleep(RELOAD_WAIT)
            st, hd, body = http_get('/', force)
            check('自定义维护页（Pro）', st == 503 and '<h1>VERIFY-HTML-TITLE</h1>' in body and TEST_HOST in body, '-> %s' % st)
        else:
            print('  跳过自定义维护页: %s' % str(j.get('error') or j.get('msg') or j)[:120])

        print('== 4. 维护放行 IP')
        g = json.loads(json.dumps(g0))
        g.setdefault('maintain', {})['exempt'] = [{'ip': '127.0.0.1', 'note': 'verify'}]
        j = api(c, H, 'global', 'PUT', g)
        check('写入放行 IP 127.0.0.1', j.get('ok') is True, '' if j.get('ok') else str(j)[:160])
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/', force)
        check('放行 IP 不返回维护页', st != 503, '-> %s' % st)

        print('== 5. 未设置截止时间')
        j = api(c, H, 'global', 'PUT', g0)
        check('恢复全局配置', j.get('ok') is True, '')
        temp['maintain_until'] = 0
        j = api(c, H, 'sites', 'PUT', {'version': 1, 'sites': sites0 + [temp]})
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/', force)
        check('GET / -> 503', st == 503, '-> %s' % st)
        check('Retry-After = 600', hd.get('retry-after') == '600', '-> %s' % hd.get('retry-after'))
        check('页面显示"恢复时间待定"', '恢复时间待定' in body, '')

        print('== 6. 截止时间已过')
        temp['maintain_until'] = int(time.time()) - 10
        j = api(c, H, 'sites', 'PUT', {'version': 1, 'sites': sites0 + [temp]})
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/', force)
        check('到点后不再返回维护页', st != 503, '-> %s' % st)

        print('== 7. 观察模式')
        temp['mode'] = 'observe'
        temp['maintain_until'] = 0
        j = api(c, H, 'sites', 'PUT', {'version': 1, 'sites': sites0 + [temp]})
        time.sleep(RELOAD_WAIT)
        st, hd, body = http_get('/', force)
        check('观察模式不返回维护页', st != 503, '-> %s' % st)

        j = api(c, H, 'status')
        stats = ((j.get('data') or {}).get('engine') or {}).get('stats') or {}
        print('  引擎统计 maintain=%s' % stats.get('maintain'))
    finally:
        print('== 8. 恢复')
        try:
            j = api(c, H, 'sites', 'PUT', {'version': 1, 'sites': sites0})
            check('站点列表已恢复', j.get('ok') is True, '' if j.get('ok') else str(j)[:160])
            j = api(c, H, 'global', 'PUT', g0)
            check('全局配置已恢复', j.get('ok') is True, '' if j.get('ok') else str(j)[:160])
            j = api(c, H, 'sites')
            check('测试站点已移除', [s['name'] for s in j['data']['sites']] == names0)
            j = api(c, H, 'global')
            check('全局 maintain 与原来一致', j['data'].get('maintain') == g0.get('maintain'))
        except Exception as ex:
            check('恢复配置', False, '-> %s' % ex)

    print('\n结果: %d 通过, %d 失败' % (ok_n, fail_n))
    return 1 if fail_n else 0


if __name__ == '__main__':
    sys.exit(main())
