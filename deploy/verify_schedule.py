# -*- coding: utf-8 -*-
"""
GmWaf 开放时间 / 处置方式 端到端验证（在服务器上以 root 运行：python3 /www/server/gmwaf/deploy/verify_schedule.py）

原理：临时把 127.0.0.1 加入"可信代理"，用 X-Forwarded-For 指定客户端 IP，直接请求本机 Nginx 上的站点，
      验证开放时间计划（关闭 / 例外 IP / 阻断 / 自定义关闭日期 / 提示页）、处置方式（地区限制默认阻断）与相关接口。
      为了不影响真实站点：全局计划只在"全天开放"状态下启用；"关闭"的计划只配在一个临时登记的测试域名上。
      结束后把 global.json、sites.json 恢复原样。测试请求的 UA 固定为 GmWaf-ScheduleVerify，便于事后识别与清理。
"""
import http.client
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta

BASE = '/www/server/gmwaf'
API = 'http://127.0.0.1:6886/api'
UA = 'Mozilla/5.0 GmWaf-ScheduleVerify/1.3'
TEST_HOST = 'gmwaf-schedule-verify.invalid'
OPEN = '1' * 24
CLOSED = '0' * 24
# "关闭"的计划：每天只在 03:00 开放一小时（守护进程要求启用时至少有一个开放小时；验证在白天执行，此时必然是关闭状态）
ROW3 = '0' * 3 + '1' + '0' * 20
ok_n, fail_n = 0, 0


def check(name, cond, detail=''):
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print('  ok   %s %s' % (name, detail))
    else:
        fail_n += 1
        print('  FAIL %s %s' % (name, detail))


def beijing_now():
    return datetime.utcnow() + timedelta(hours=8)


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
            try:
                return json.loads(e.read())
            except Exception:
                return {'ok': False, 'msg': 'HTTP %s' % e.code}

    def hit(host, xff, path='/', want_headers=False):
        # 返回 (状态码, 响应体, 响应头)；连接被直接断开（nginx 444）时状态码记为 444
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection('127.0.0.1', 443, context=ctx, timeout=15)
        try:
            conn.request('GET', path, headers={'Host': host, 'User-Agent': UA, 'X-Forwarded-For': xff})
            resp = conn.getresponse()
            body = resp.read(6000).decode('utf-8', 'ignore')
            return resp.status, body, dict(resp.getheaders())
        except Exception:
            return 444, '', {}
        finally:
            conn.close()

    def closed_week(**extra):
        s = {'enabled': True, 'tz_offset': 480, 'week': [ROW3] * 7,
             'holidays': {'enabled': True, 'follow_makeup': True, 'closed': [], 'open': [], 'overrides': {}},
             'notice': {'title': '', 'subtitle': '', 'contact': '验证联系 0000', 'html': ''}, 'exempt': []}
        s.update(extra)
        return s

    # ------------------------------------------------------------------
    print('== 接口')
    g = api('GET', 'global')['data']
    backup = json.dumps(g)
    check('GET global 带处置方式与开放时间对象', isinstance(g.get('actions'), dict) and isinstance(g.get('schedule'), dict), '')
    check('处置方式默认值合法', g['actions'].get('region') in ('block', 'reject') and g['actions'].get('rule') in ('block', 'reject'), '-> %s' % g.get('actions'))
    cal = api('GET', 'schedule/calendar')['data']
    check('节假日日历已加载', cal.get('calendar', {}).get('loaded') is True, '-> %s' % cal.get('calendar'))
    years = cal.get('years') or []
    check('日历覆盖 2026、2027 年', 2026 in years and 2027 in years, '-> %s' % years)
    check('日历 2027 年含春节与调休上班日', cal['calendar']['years'].get('2027') == 29, '-> %s' % cal['calendar'].get('years'))
    pv = api('POST', 'schedule/preview', {'schedule': g['schedule'], 'from': '2027-01-29', 'days': 20})['data']
    check('预览返回特殊日期', pv.get('from') == '2027-01-29' and len(pv.get('days') or []) == 11, '-> %s 天' % len(pv.get('days') or []))
    d0 = (pv.get('days') or [{}])[0]
    check('预览首日为 2027-01-31 调休上班', d0.get('date') == '2027-01-31' and d0.get('kind') == 'work' and d0.get('hours') == '08:00-20:00', '-> %s' % d0)
    check('预览含操作者 IP 字段', 'client_ip' in pv, '-> %s' % pv.get('client_ip'))
    pv2 = api('POST', 'schedule/preview', {'schedule': closed_week(), 'from': '2028-06-01', 'days': 30})['data']
    check('日历未覆盖的年份被标出', pv2.get('missing_years') == [2028], '-> %s' % pv2.get('missing_years'))
    pv3 = api('POST', 'schedule/preview')['data']
    check('省略计划时用已保存的全局计划', pv3.get('enabled') == bool(g['schedule'].get('enabled')), '-> %s' % pv3.get('enabled'))

    print('== 配置校验')
    bad = json.loads(json.dumps(g))
    bad['schedule'] = closed_week(week=[CLOSED] * 7)
    r = api('PUT', 'global', bad)
    check('启用开放时间但没有开放小时被拒绝', r.get('ok') is False and '至少选择一个小时' in (r.get('msg') or ''), '-> %s' % r.get('msg'))
    bad['schedule'] = closed_week(week=[OPEN] * 7)
    bad['schedule']['holidays']['closed'] = ['2027-02-30']
    r = api('PUT', 'global', bad)
    check('不存在的日期被拒绝', r.get('ok') is False and 'YYYY-MM-DD' in (r.get('msg') or ''), '-> %s' % r.get('msg'))
    bad['schedule'] = closed_week(week=[OPEN] * 7)
    bad['schedule']['exempt'] = [{'ip': '300.1.1.1', 'note': '', 'expire': 0}]
    r = api('PUT', 'global', bad)
    check('不合法的例外 IP 被拒绝', r.get('ok') is False and '例外 IP' in (r.get('msg') or ''), '-> %s' % r.get('msg'))
    bad['schedule'] = json.loads(backup)['schedule']  # 保持原样（只测处置方式的规范化）
    bad['actions'] = dict(g['actions'], rule='nope')
    r = api('PUT', 'global', bad)
    check('不合法的处置方式回到默认值', r.get('ok') is True and r['data']['actions']['rule'] == 'reject', '-> %s' % (r.get('data') or {}).get('actions'))
    time.sleep(1.2)
    g = api('GET', 'global')['data']
    same = json.dumps(g, sort_keys=True) == json.dumps(json.loads(backup), sort_keys=True)
    check('校验类用例未改动线上配置', same, '' if same else '-> 有差异')

    # ------------------------------------------------------------------
    sites_backup = json.dumps(api('GET', 'sites')['data'])
    sites_doc = json.loads(sites_backup)
    real_host = None
    for s in sites_doc['sites']:
        if s.get('enabled', True) and s.get('hosts'):
            real_host = s['hosts'][0]
            break
    print('真实站点域名: %s   测试域名: %s   当前北京时间: %s' % (real_host, TEST_HOST, beijing_now().strftime('%Y-%m-%d %H:%M')))

    def apply(schedule=None, site_schedule=None, site_mode='custom', actions=None, region=None):
        ng = json.loads(backup)
        tp = list(ng.get('trusted_proxies') or [])
        if '127.0.0.1' not in tp:
            tp.append('127.0.0.1')
        ng['trusted_proxies'] = tp
        ng['schedule'] = schedule or {'enabled': False, 'tz_offset': 480, 'week': [OPEN] * 7,
                                      'holidays': {'enabled': False, 'follow_makeup': True, 'closed': [], 'open': [], 'overrides': {}},
                                      'notice': {'title': '', 'subtitle': '', 'contact': '', 'html': ''}, 'exempt': []}
        ng['actions'] = dict(ng.get('actions') or {})
        ng['actions'].update(actions or {})
        if region is not None:
            ng['region'] = region
        r = api('PUT', 'global', ng)
        assert r.get('ok'), r
        ns = json.loads(sites_backup)
        ns['sites'] = [s for s in ns['sites'] if s.get('name') != TEST_HOST]
        site = {'name': TEST_HOST, 'hosts': [TEST_HOST], 'enabled': True, 'defense_level': 0, 'schedule_mode': site_mode}
        if site_mode == 'custom':
            site['schedule'] = site_schedule or closed_week()
        ns['sites'].append(site)
        r = api('PUT', 'sites', ns)
        assert r.get('ok'), r
        time.sleep(1.8)

    def logs_of(ip, action):
        rows = (api('GET', 'attack_logs?ip=%s&cat=schedule&action=%s&size=5' % (ip, action))['data'].get('rows') or [])
        return [l for l in rows if 'GmWaf-ScheduleVerify' in (l.get('ua') or '')]

    try:
        print('== 全局计划全天开放 + 测试站点单独设置：全天关闭')
        # 全局计划关闭节假日规则：法定节假日按日历会整体关闭，真实站点就不是"全天开放"了
        apply(schedule={'enabled': True, 'tz_offset': 480, 'week': [OPEN] * 7,
                        'holidays': {'enabled': False, 'follow_makeup': True, 'closed': [], 'open': [], 'overrides': {}},
                        'notice': {'title': '', 'subtitle': '', 'contact': '', 'html': ''}, 'exempt': []})
        st, body, h = hit(real_host, '223.5.5.5')
        check('真实站点跟随全局（全天开放）可访问', st == 200, '-> %s' % st)
        st, body, h = hit(TEST_HOST, '223.5.5.5')
        check('非开放时间返回 503', st == 503, '-> %s' % st)
        st, body, h = hit(TEST_HOST, '223.5.5.5', path='/?id=1%27%20union%20select%201,2,3--')
        check('开放时间先于规则检测：非开放时间的攻击请求按时间处理（503 提示页）', st == 503 and '系统暂未开放访问' in body, '-> %s' % st)
        check('提示页为默认标题', '系统暂未开放访问' in body, '')
        check('提示页含联系方式', '验证联系 0000' in body, '')
        check('提示页含域名与落款', TEST_HOST in body and '感梦nginx防火墙' in body, '')
        # 下次开放 = 从今天起第一个不是节假日的日子的 03:00（北京时间）；用预览接口取节假日，避免把日历写死在脚本里
        ra = {k.lower(): v for k, v in h.items()}.get('retry-after')
        pv = api('POST', 'schedule/preview', {'schedule': closed_week(), 'days': 12})['data']
        closed_days = {d['date'] for d in pv['days'] if not d.get('open')}
        d = beijing_now()
        for _ in range(12):
            if d.strftime('%Y-%m-%d') not in closed_days and d.hour <= 3:
                break
            d = d.replace(hour=3, minute=0, second=0) + timedelta(days=1)
        expect = int((d - beijing_now()).total_seconds())
        check('下次开放为最近一个非节假日的 03:00，Retry-After 正确', ra is not None and abs(int(ra) - expect) <= 10,
              '-> Retry-After %s，预期 %s（%s）' % (ra, expect, d.strftime('%Y-%m-%d %H:%M')))
        check('提示页无脚本', '<script' not in body, '')
        time.sleep(2.5)
        rows = logs_of('223.5.5.5', 'block')
        check('非开放时间已写入攻击日志（拒绝 / 503）', len(rows) >= 1, '-> %d 条' % len(rows))
        if rows:
            check('记录状态码为 503 且带域名', rows[0].get('status') == 503 and rows[0].get('host') == TEST_HOST, '-> %s %s' % (rows[0].get('status'), rows[0].get('host')))
            print('       %s %s %s -> %s' % (rows[0]['ip'], rows[0]['rule'], rows[0]['action'], rows[0].get('host')))

        print('== 例外 IP：只跳过开放时间检查')
        apply(site_schedule=closed_week(exempt=[{'ip': '223.5.5.0/24', 'note': '验证', 'expire': 0}]))
        st, body, h = hit(TEST_HOST, '223.5.5.5')
        check('例外网段内 IP 可访问', st == 200, '-> %s' % st)
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('例外网段内其它 IP 可访问', st == 200, '-> %s' % st)
        apply(site_schedule=closed_week(exempt=[{'ip': '223.5.5.5', 'note': '', 'expire': int(time.time()) - 10}]))
        st, body, h = hit(TEST_HOST, '223.5.5.5')
        check('已过期的例外条目不生效', st == 503, '-> %s' % st)

        print('== 处置方式：非开放时间设为阻断')
        apply(site_schedule=closed_week(), actions={'schedule': 'block'})
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('阻断：连接直接断开（444）', st == 444, '-> %s' % st)
        time.sleep(2.5)
        rows = logs_of('223.5.5.6', 'drop')
        check('阻断已写入攻击日志（阻断 / 444）', len(rows) >= 1, '-> %d 条' % len(rows))
        if rows:
            check('阻断记录状态码为 444', rows[0].get('status') == 444, '-> %s' % rows[0].get('status'))

        print('== 站点方式：不限制 / 跟随全局')
        apply(site_mode='off', actions={'schedule': 'block'})
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('本站不限制时可访问', st == 200, '-> %s' % st)
        apply(site_mode='global', actions={'schedule': 'block'})
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('跟随全局（全天开放）时可访问', st == 200, '-> %s' % st)

        print('== 下次开放时间与 Retry-After（每天只开放 2 小时后的那个小时）')
        hour = (beijing_now().hour + 2) % 24
        row = ''.join('1' if i == hour else '0' for i in range(24))
        apply(site_schedule=closed_week(week=[row] * 7, holidays={'enabled': False, 'follow_makeup': True, 'closed': [], 'open': [], 'overrides': {}}))
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        ra = {k.lower(): v for k, v in h.items()}.get('retry-after')
        check('当前关闭返回 503', st == 503, '-> %s' % st)
        check('Retry-After 在 1–2 小时之间', ra is not None and 3500 <= int(ra) <= 7300, '-> %s' % ra)
        check('提示页含下次开放时间与开放时间说明', '下次开放' in body and '%02d:00' % hour in body, '')

        print('== 自定义关闭日期与单日指定')
        today = beijing_now().strftime('%Y-%m-%d')
        s = closed_week(week=[OPEN] * 7)
        s['holidays']['closed'] = [today]
        apply(site_schedule=s)
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('额外关闭日期全天关闭', st == 503, '-> %s' % st)
        s['holidays']['closed'] = []
        s['holidays']['open'] = [today]
        s['holidays']['overrides'] = {today: 'closed'}
        apply(site_schedule=s)
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('单日指定关闭优先于额外开放日期', st == 503, '-> %s' % st)
        s['holidays']['overrides'] = {today: 'work'}
        apply(site_schedule=s)
        st, body, h = hit(TEST_HOST, '223.5.5.6')
        check('单日指定按工作日开放时可访问（全天开放网格）', st == 200, '-> %s' % st)

        print('== 处置方式：地区限制默认阻断')
        region = {'enabled': True, 'mode': 'allow', 'areas': ['国内']}
        apply(site_mode='off', region=region)
        st, body, h = hit(real_host, '223.5.5.5')
        check('国内 IP 不受地区限制', st == 200, '-> %s' % st)
        st, body, h = hit(real_host, '8.8.8.8')
        check('地区限制默认阻断：连接直接断开', st == 444, '-> %s' % st)
        apply(site_mode='off', region=region, actions={'region': 'reject'})
        st, body, h = hit(real_host, '8.8.4.4')
        check('处置方式设为拒绝：返回 403 阻断页', st == 403 and '地区' in body, '-> %s %s' % (st, body[:40].replace('\n', ' ')))
        time.sleep(2.5)
        acts = set()
        for ip in ('8.8.8.8', '8.8.4.4'):
            rows = [l for l in (api('GET', 'attack_logs?ip=%s&cat=region&size=5' % ip)['data'].get('rows') or []) if 'GmWaf-ScheduleVerify' in (l.get('ua') or '')]
            acts |= {l.get('action') for l in rows}
        check('地区限制的阻断与拒绝都已写入日志', acts >= {'drop', 'block'}, '-> %s' % sorted(acts))

        print('== 恢复')
    finally:
        r = api('PUT', 'global', json.loads(backup))
        print('已恢复 global.json: %s' % r.get('ok'))
        r = api('PUT', 'sites', json.loads(sites_backup))
        print('已恢复 sites.json: %s' % r.get('ok'))
        time.sleep(1.5)
        g2 = api('GET', 'global')['data']
        same = json.dumps(g2, sort_keys=True) == json.dumps(json.loads(backup), sort_keys=True)
        check('恢复后配置与测试前一致', same, '' if same else '-> 有差异')
    print('\n结果: %d 通过, %d 失败' % (ok_n, fail_n))
    return 1 if fail_n else 0


if __name__ == '__main__':
    sys.exit(main())
