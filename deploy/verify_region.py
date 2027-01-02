# -*- coding: utf-8 -*-
"""
GmWaf 地区限制 / 观察模式 / 处置方式 端到端验证（1.3.0 起地区限制默认阻断：连接直接断开，用例里同时验证"拒绝"返回 403 页面）（在服务器上以 root 运行：python3 /www/server/gmwaf/deploy/verify_region.py）

原理：临时把 127.0.0.1 加入"可信代理"，用 X-Forwarded-For 伪装客户端 IP，直接请求本机 Nginx 上的真实站点，
      验证地区限制、自定义分组与观察模式在引擎中生效；结束后把 global.json、region_groups.json 恢复原样。
      测试请求的 UA 固定为 GmWaf-RegionVerify，便于事后从攻击日志中识别并清理。
"""
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

BASE = '/www/server/gmwaf'
API = 'http://127.0.0.1:6886/api'
UA = 'Mozilla/5.0 GmWaf-RegionVerify/1.1'
ok_n, fail_n = 0, 0


def check(name, cond, detail=''):
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print('  ok   %s %s' % (name, detail))
    else:
        fail_n += 1
        print('  FAIL %s %s' % (name, detail))


def main():
    token = json.load(open(BASE + '/conf/daemon.json'))['token']

    def api(method, ep, data=None):
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(API + '/' + ep, data=body, method=method,
                                    headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            # 接口用 400/500 + JSON 表示业务错误
            try:
                return json.loads(e.read())
            except Exception:
                return {'ok': False, 'msg': 'HTTP %s' % e.code}

    def hit(host, xff, path='/', times=1):
        import http.client
        out = []
        for _ in range(times):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection('127.0.0.1', 443, context=ctx, timeout=15)
            try:
                conn.request('GET', path, headers={'Host': host, 'User-Agent': UA, 'X-Forwarded-For': xff})
                resp = conn.getresponse()
                body = resp.read(4000).decode('utf-8', 'ignore')
                out.append((resp.status, body))
            except Exception:
                # 阻断（nginx 444）：连接直接断开，没有响应
                out.append((444, ''))
            finally:
                conn.close()
        return out

    geo = api('GET', 'geo/status')['data']
    print('归属地库: ready=%s version=%s created=%s' % (geo.get('ready'), geo.get('version'), geo.get('created')))
    check('归属地库已加载', bool(geo.get('ready')), '' if geo.get('ready') else '-> %s' % (geo.get('error') or geo.get('msg')))
    if not geo.get('ready'):
        print('\n结果: %d 通过, %d 失败' % (ok_n, fail_n))
        return 1

    g = api('GET', 'global')['data']
    backup = json.dumps(g)
    groups_backup = json.dumps(api('GET', 'region_groups')['data'].get('groups') or [])
    sites = api('GET', 'sites')['data']['sites']
    host = None
    for s in sites:
        # 优先选跟随全局地区限制的站点：单独设置了地区限制的站点不随全局配置变化
        if s.get('enabled', True) and s.get('hosts') and s.get('region') is None:
            host = s['hosts'][0]
            break
    for s in sites:
        if host is None and s.get('enabled', True) and s.get('hosts'):
            host = s['hosts'][0]
    host = host or 'localhost'
    print('测试站点域名: %s   当前模式: %s' % (host, g.get('mode')))

    def apply(region, mode=None, cc=None, actions=None):
        ng = json.loads(backup)
        tp = list(ng.get('trusted_proxies') or [])
        if '127.0.0.1' not in tp:
            tp.append('127.0.0.1')
        ng['trusted_proxies'] = tp
        ng['region'] = region
        # 1.3.0 起地区限制默认"阻断"（静默断开）；除专门验证处置方式的用例外，这里都设为"拒绝"以便用 403 页面判断命中
        ng['actions'] = dict(ng.get('actions') or {})
        ng['actions']['region'] = 'reject'
        ng['actions'].update(actions or {})
        if mode:
            ng['mode'] = mode
        if cc:
            ng['cc'] = dict(ng.get('cc') or {}, **cc)
        r = api('PUT', 'global', ng)
        assert r.get('ok'), r
        time.sleep(1.6)

    def logs_of(ip, cat, action):
        rows = (api('GET', 'attack_logs?ip=%s&cat=%s&action=%s&size=5' % (ip, cat, action))['data'].get('rows') or [])
        return [l for l in rows if 'GmWaf-RegionVerify' in (l.get('ua') or '')]

    try:
        # 基线：无地区限制
        st, body = hit(host, '8.8.8.8')[0]
        check('基线（无限制）8.8.8.8 可访问', st == 200, '-> %s' % st)

        print('== 拦截模式：deny 国外（处置方式：默认阻断）')
        apply({'enabled': True, 'mode': 'deny', 'areas': ['国外']}, actions={'region': 'block'})
        st, body = hit(host, '8.8.4.4')[0]
        check('deny 国外 阻断 8.8.4.4(美国)：连接直接断开', st == 444, '-> %s %s' % (st, body[:60].replace('\n', ' ')))
        print('== 拦截模式：deny 国外（处置方式：拒绝）')
        apply({'enabled': True, 'mode': 'deny', 'areas': ['国外']})
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 国外 拒绝 8.8.8.8(美国)：403 提示页', st == 403 and '地区' in body, '-> %s %s' % (st, body[:60].replace('\n', ' ')))
        st, body = hit(host, '1.2.4.8')[0]
        check('deny 国外 放行 1.2.4.8(中国)', st == 200, '-> %s' % st)
        st, body = hit(host, '223.5.5.5')[0]
        check('deny 国外 放行 223.5.5.5(中国)', st == 200, '-> %s' % st)
        st, body = hit(host, '8.8.8.8', path='/?id=1%27%20union%20select%201,2,3--')[0]
        check('地区限制先于规则检测：被地区拒绝的攻击请求按地区处理（403 地区页）', st == 403 and '地区' in body, '-> %s' % st)
        # 1.8.1：可信代理取 X-Forwarded-For 从右往左跳过可信代理。代理追加式转发时左侧是客户端自带的值，可以伪造
        st, body = hit(host, '223.5.5.5, 8.8.8.8')[0]
        check('可信代理从右侧取客户端 IP：伪造的左侧地址（国内）不能绕过地区限制', st == 403, '-> %s' % st)
        st, body = hit(host, '8.8.8.8, 223.5.5.5')[0]
        check('可信代理从右侧取客户端 IP：右侧为真实地址（国内）时放行', st == 200, '-> %s' % st)

        print('== 白名单模式：allow 中国 / 国内')
        apply({'enabled': True, 'mode': 'allow', 'areas': ['中国']})
        st, body = hit(host, '8.8.8.8')[0]
        check('allow 中国 拦截 8.8.8.8', st == 403, '-> %s' % st)
        st, body = hit(host, '223.5.5.5')[0]
        check('allow 中国 放行 223.5.5.5', st == 200, '-> %s' % st)
        apply({'enabled': True, 'mode': 'allow', 'areas': ['国内']})
        st, body = hit(host, '1.36.0.1')[0]
        check('allow 国内 放行 1.36.0.1(香港)', st == 200, '-> %s' % st)
        st, body = hit(host, '8.8.8.8')[0]
        check('allow 国内 拦截 8.8.8.8', st == 403, '-> %s' % st)

        print('== 中国大陆（不含港澳台）与港澳')
        apply({'enabled': True, 'mode': 'allow', 'areas': ['中国大陆']})
        st, body = hit(host, '223.5.5.5')[0]
        check('allow 中国大陆 放行 223.5.5.5', st == 200, '-> %s' % st)
        st, body = hit(host, '1.36.0.1')[0]
        check('allow 中国大陆 拦截 1.36.0.1(香港)', st == 403, '-> %s' % st)
        apply({'enabled': True, 'mode': 'allow', 'areas': ['中国大陆', '港澳']})
        st, body = hit(host, '1.36.0.1')[0]
        check('allow 中国大陆+港澳 放行 1.36.0.1(香港)', st == 200, '-> %s' % st)
        st, body = hit(host, '8.8.8.8')[0]
        check('allow 中国大陆+港澳 拦截 8.8.8.8', st == 403, '-> %s' % st)

        print('== 省份 / 国家')
        apply({'enabled': True, 'mode': 'deny', 'areas': ['浙江']})
        st, body = hit(host, '223.5.5.5')[0]
        check('deny 浙江 拦截 223.5.5.5(杭州)', st == 403, '-> %s' % st)
        st, body = hit(host, '1.2.4.8')[0]
        check('deny 浙江 放行 1.2.4.8', st == 200, '-> %s' % st)
        apply({'enabled': True, 'mode': 'deny', 'areas': ['美国']})
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 美国 拦截 8.8.8.8', st == 403, '-> %s' % st)
        st, body = hit(host, '223.5.5.5')[0]
        check('deny 美国 放行 223.5.5.5', st == 200, '-> %s' % st)

        print('== 大洲')
        apply({'enabled': True, 'mode': 'deny', 'areas': ['欧洲']})
        st, body = hit(host, '185.220.101.1')[0]
        check('deny 欧洲 拦截 185.220.101.1(德国)', st == 403, '-> %s' % st)
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 欧洲 放行 8.8.8.8(美国)', st == 200, '-> %s' % st)
        apply({'enabled': True, 'mode': 'deny', 'areas': ['北美洲']})
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 北美洲 拦截 8.8.8.8(美国)', st == 403, '-> %s' % st)
        apply({'enabled': True, 'mode': 'deny', 'areas': ['中东']})
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 中东 放行 8.8.8.8(美国)', st == 200, '-> %s' % st)

        print('== 自定义地区分组')
        r = api('PUT', 'region_groups', {'version': 1, 'groups': [
            {'id': '', 'name': '验证-欧美', 'areas': ['美国', '欧洲']},
            {'id': '', 'name': '验证-含省份', 'areas': ['广东', '香港']},
        ] + json.loads(groups_backup)})
        check('PUT region_groups 创建分组', r.get('ok'), '' if r.get('ok') else '-> %s' % r.get('msg'))
        r = api('PUT', 'region_groups', {'version': 1, 'groups': [{'id': '', 'name': '坏分组', 'areas': ['不存在的地区']}] + json.loads(groups_backup)})
        check('分组成员不可识别时被拒绝', r.get('ok') is False, '-> %s' % r.get('msg'))
        r = api('PUT', 'region_groups', {'version': 1, 'groups': [{'id': '', 'name': '欧洲', 'areas': ['美国']}]})
        check('分组名不能与内置地区重名', r.get('ok') is False, '-> %s' % r.get('msg'))
        time.sleep(1.6)
        apply({'enabled': True, 'mode': 'deny', 'areas': ['验证-欧美']})
        st, body = hit(host, '8.8.8.8')[0]
        check('deny 分组 拦截 8.8.8.8(美国)', st == 403, '-> %s' % st)
        st, body = hit(host, '185.220.101.1')[0]
        check('deny 分组 拦截 185.220.101.1(德国)', st == 403, '-> %s' % st)
        st, body = hit(host, '223.5.5.5')[0]
        check('deny 分组 放行 223.5.5.5(中国)', st == 200, '-> %s' % st)
        apply({'enabled': True, 'mode': 'deny', 'areas': ['验证-含省份']})
        st, body = hit(host, '1.36.0.1')[0]
        check('deny 分组(含香港) 拦截 1.36.0.1(香港)', st == 403, '-> %s' % st)
        st, body = hit(host, '223.5.5.5')[0]
        check('deny 分组(含香港) 放行 223.5.5.5(浙江)', st == 200, '-> %s' % st)
        # 地区限制里写引擎不认识的名字 → 保存被拒绝
        bad = json.loads(backup)
        bad['region'] = {'enabled': True, 'mode': 'deny', 'areas': ['美园']}
        r = api('PUT', 'global', bad)
        check('无法识别的地区名被拒绝', r.get('ok') is False and '美园' in (r.get('msg') or ''), '-> %s' % r.get('msg'))
        time.sleep(1.2)

        # 拦截与观察共用同一个限速键（每个 IP 每分钟一条），观察模式换一个未用过的 IP
        print('== 观察模式：地区命中只记录不拦截')
        apply({'enabled': True, 'mode': 'deny', 'areas': ['国外']}, mode='observe')
        results = hit(host, '9.9.9.9', times=3)
        check('observe deny 国外 放行 9.9.9.9', all(s == 200 for s, _ in results), '-> %s' % [s for s, _ in results])
        apply({'enabled': True, 'mode': 'allow', 'areas': ['中国大陆']}, mode='observe')
        st, body = hit(host, '9.9.9.9')[0]
        check('observe allow 中国大陆 放行 9.9.9.9', st == 200, '-> %s' % st)
        time.sleep(2.5)
        rows = logs_of('9.9.9.9', 'region', 'observe')
        check('地区命中已写入观察日志', len(rows) >= 1, '-> %d 条' % len(rows))
        for l in rows[:3]:
            print('       %s %s %s -> %s | %s' % (l['ip'], l['rule'], l['action'], l.get('host'), l.get('region')))
        if rows:
            check('观察记录状态码为 0', rows[0].get('status') == 0, '-> %s' % rows[0].get('status'))
            check('观察记录带访问域名', bool(rows[0].get('host')), '-> %s' % rows[0].get('host'))

        print('== 观察模式：CC 超限只记录不封禁')
        apply({'enabled': False, 'mode': 'deny', 'areas': []}, mode='observe', cc={'enabled': True, 'cycle': 10, 'threshold': 5, 'mode': 'block', 'count_static': True})
        results = hit(host, '9.9.9.9', times=9)
        check('observe CC 超限请求全部放行', all(s == 200 for s, _ in results), '-> %s' % [s for s, _ in results])
        bans = api('GET', 'bans')['data'].get('bans') or []
        check('observe CC 不产生封禁', not any(b.get('ip') == '9.9.9.9' for b in bans), '')
        time.sleep(2.5)
        rows = logs_of('9.9.9.9', 'cc', 'observe')
        check('CC 超限已写入观察日志', len(rows) >= 1, '-> %d 条' % len(rows))
        check('CC 观察记录每个 IP 每分钟最多一条', len(rows) <= 1, '-> %d 条' % len(rows))

        print('== 恢复：拦截模式 + 关闭地区限制')
        apply({'enabled': False, 'mode': 'deny', 'areas': []})
        st, body = hit(host, '8.8.8.8')[0]
        check('关闭地区限制后 8.8.8.8 可访问', st == 200, '-> %s' % st)
        time.sleep(1.2)
        logs = (api('GET', 'attack_logs?cat=region&action=block&size=5')['data'].get('rows') or [])
        check('地区拒绝已写入攻击日志（动作 = 拒绝）', len(logs) >= 1, '-> %d 条' % len(logs))
        drops = (api('GET', 'attack_logs?cat=region&action=drop&size=5')['data'].get('rows') or [])
        check('地区阻断已写入攻击日志（动作 = 阻断）', len(drops) >= 1, '-> %d 条' % len(drops))
        for l in logs[:3]:
            print('       %s %s %s -> %s | %s' % (l['ip'], l['rule'], l['action'], l.get('host'), l.get('region')))
        if logs:
            check('拦截记录带访问域名', bool(logs[0].get('host')), '-> %s' % logs[0].get('host'))
    finally:
        r = api('PUT', 'global', json.loads(backup))
        print('已恢复 global.json: %s' % r.get('ok'))
        r = api('PUT', 'region_groups', {'version': 1, 'groups': json.loads(groups_backup)})
        print('已恢复 region_groups.json: %s' % r.get('ok'))
    print('\n结果: %d 通过, %d 失败' % (ok_n, fail_n))
    return 1 if fail_n else 0


if __name__ == '__main__':
    sys.exit(main())
