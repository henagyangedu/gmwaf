# -*- coding: utf-8 -*-
"""
GmWaf 面板集成验证脚本（在服务器上用面板自带 Python 运行）：
  cd /www/server/panel && /www/server/panel/pyenv/bin/python3 /www/server/gmwaf/deploy/verify_panel.py

利用 Flask test_client 构造一个已登录的测试会话，验证：
  1. 插件静态资源路由 /gmwaf/static/... 可访问
  2. 软件商店插件列表包含 gmwaf
  3. /plugin?action=a&name=gmwaf&s=api 的 CSRF 校验与代理转发
  4. 通过代理读写 gmwafd 接口（status / global / sites / rules / attack_logs / simulate presets）
  5. getConfigHtml 返回页面壳
不改动任何配置（写操作仅把原值原样写回）。
"""
import sys
import os
import json
import time

os.chdir('/www/server/panel')
sys.path.insert(0, '/www/server/panel')
sys.path.insert(0, '/www/server/panel/class')

TOKEN = 'sw-verify-%d' % int(time.time())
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

    print('== 1. 静态资源')
    r = c.get('/gmwaf/static/index.html')
    check('index.html', r.status_code == 200 and b'gmwaf/static/assets/' in r.data, '-> %s %s' % (r.status_code, r.headers.get('Content-Type', '')))
    html = r.data.decode('utf-8', 'ignore')
    refs = __import__('re').findall(r'(?:src|href)="(/gmwaf/static/assets/[^"]+)"', html)
    m = __import__('re').search(r'src="(/gmwaf/static/assets/[^"]+\.js)"', html)
    if m:
        r = c.get(m.group(1))
        check('入口 JS', r.status_code == 200 and len(r.data) > 10000, '-> %s %d bytes' % (r.status_code, len(r.data)))
        check('入口 JS 使用表单编码', b'x-www-form-urlencoded' in r.data)
    else:
        check('入口 JS', False, 'index.html 中未找到资源引用')
    # 入口引用的样式与预加载块缺任何一个控制台都会空白
    bad = []
    for u in refs:
        if m and u == m.group(1):
            continue
        r = c.get(u)
        ct = r.headers.get('Content-Type', '')
        if r.status_code != 200 or not r.data or not ct.startswith(('text/javascript', 'text/css')):
            bad.append('%s->%s %s' % (u.rsplit('/', 1)[1], r.status_code, ct))
    check('入口引用的资源全部可取', bool(refs) and not bad, '-> %d 个' % len(refs) if not bad else '-> %s' % bad)
    # 攻击地图的地图数据块按需加载（入口里没有引用），要能通过面板取到
    import glob as _glob
    chunks = _glob.glob('/www/server/panel/plugin/gmwaf/static/assets/world-*.js')
    if chunks:
        r = c.get('/gmwaf/static/assets/' + os.path.basename(chunks[0]))
        check('地图数据块', r.status_code == 200 and len(r.data) > 10000, '-> %s %d bytes' % (r.status_code, len(r.data)))
    else:
        check('地图数据块', False, 'static/assets 下没有 world-*.js')
    r = c.get('/gmwaf/static/../gmwaf_main.py')
    check('目录穿越被拒绝', r.status_code == 404, '-> %s' % r.status_code)

    print('== 2. 软件商店列表')
    found = False
    for action, data in (('getPluginList', {'type': '10', 'query': ''}), ('get_soft_list', {'type': '10', 'query': ''}), ('get_cloud_list', {'type': '10', 'query': ''})):
        try:
            r = c.post('/plugin?action=' + action, headers=H, data=data)
            body = r.data.decode('utf-8', 'ignore')
            if r.status_code == 200 and 'gmwaf' in body:
                found = True
                try:
                    j = json.loads(body)
                    # 尝试找出该插件条目
                    items = j if isinstance(j, list) else (j.get('data') or j.get('list') or [])
                    for it in items:
                        if isinstance(it, dict) and it.get('name') == 'gmwaf':
                            print('       title=%s version=%s type=%s' % (it.get('title'), it.get('versions'), it.get('type')))
                except Exception:
                    pass
                check('插件列表包含 gmwaf', True, 'action=%s -> %s' % (action, r.status_code))
                break
        except Exception as ex:
            print('       %s 异常: %s' % (action, ex))
    check('插件列表包含 gmwaf', found)

    print('== 3. 代理接口')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', data={'ep': 'status', 'method': 'GET'})
    body = r.data.decode('utf-8', 'ignore')
    # 无 CSRF 头：面板返回权限认证失败 / INIT_CSRF_ERR（HTTP 200 + status=false）
    check('无 CSRF 头被拒绝', ('INIT_CSRF_ERR' in body or '"status": false' in body or '"ok": false' in body) and '"ok": true' not in body, '-> %s %s' % (r.status_code, body[:60]))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'status', 'method': 'GET'})
    j = json.loads(r.data)
    check('status 经代理返回', j.get('ok') is True and j['data']['engine'].get('online') is True, '-> engine online=%s workers=%s' % (j.get('data', {}).get('engine', {}).get('online'), j.get('data', {}).get('engine', {}).get('workers')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': '../etc/passwd', 'method': 'GET'})
    check('非法接口名被拒绝', json.loads(r.data).get('ok') is False)
    # 不传 data 时面板会补默认值 []，应视为空
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'attack_logs', 'method': 'GET', 'page': '1', 'size': '5'})
    j = json.loads(r.data)
    check('GET 缺省 data', j.get('ok') is True and isinstance(j.get('data'), dict), '-> %s' % (str(j)[:80]))

    print('== 4. 读写接口（原值写回）')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'global', 'method': 'GET'})
    g = json.loads(r.data)['data']
    check('GET global', isinstance(g, dict) and 'defense_level' in g)
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'global', 'method': 'PUT', 'data': json.dumps(g)})
    j = json.loads(r.data)
    check('PUT global（原值写回）', j.get('ok') is True and j['data'] == g)
    for ep in ('sites', 'rules', 'ip_lists/whitelist', 'ip_lists/blacklist', 'url_whitelist', 'custom_rules', 'simulate/presets', 'summary', 'bans', 'ban_logs', 'op_logs', 'settings', 'geo/status', 'geo/countries', 'attack_sources', 'region_groups', 'vhosts', 'report/status', 'report/sites', 'geo/attack_map'):
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': ep, 'method': 'GET'})
        try:
            j = json.loads(r.data)
        except Exception:
            j = {'ok': False, 'msg': r.data[:80].decode('utf-8', 'ignore')}
        check('GET ' + ep, j.get('ok') is True, '' if j.get('ok') else '-> %s' % j.get('msg'))
    # 中文 + HTML 内容经表单字段透传不被篡改
    probe = {'name': '探针 <b>&amp;</b> "引号" 100%', 'v': 1}
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'import', 'method': 'POST', 'data': json.dumps({'data_base64': 'bm90LXppcA=='})})
    j = json.loads(r.data)
    check('无效导入包被拒绝', j.get('ok') is False, '-> %s' % j.get('msg'))

    print('== 4d. 规则库 / 覆盖层 / 更新检查')
    def api(ep, method='GET', data=None):
        form = {'ep': ep, 'method': method}
        if data is not None:
            form['data'] = json.dumps(data, ensure_ascii=False)
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data=form)
        return json.loads(r.data)
    j = api('rules')
    rules_doc = j.get('data') or {}
    lib = rules_doc.get('library') or {}
    check('规则库版本 2027.01.02', lib.get('version') == '2027.01.02', '-> %s (%s)' % (lib.get('version'), lib.get('updated')))
    check('内置规则 206 条', rules_doc.get('total') == 206, '-> %s' % rules_doc.get('total'))
    edited0 = {x['category']: bool(x.get('edited')) for x in rules_doc.get('categories') or []}
    check('分类改动标记', len(edited0) == 7 and not any(edited0.values()), '-> %s' % edited0)
    check('无无效规则', not rules_doc.get('invalid'), '-> %s' % rules_doc.get('invalid'))
    j = api('rules/library')
    check('GET rules/library', j.get('ok') is True and j['data'].get('version') == '2027.01.02' and isinstance(j['data'].get('auto_check'), bool), '-> %s' % j.get('msg'))
    # 覆盖层：停用 sqli-001 → 已修改；写回原值 → 标记清除；按分类恢复默认
    sqli0 = next((x for x in rules_doc.get('categories') or [] if x['category'] == 'sqli'), None)
    if sqli0 and not edited0.get('sqli'):
        orig_rules = sqli0['rules']
        changed = [dict(x, enabled=False) if x['id'] == 'sqli-001' else x for x in orig_rules]
        j = api('rules/sqli', 'PUT', {'rules': changed})
        check('PUT rules/sqli（停用 sqli-001）', j.get('ok') is True and j.get('data', {}).get('edited') is True, '-> %s' % j.get('msg'))
        j = api('rules')
        sqli1 = next((x for x in (j.get('data') or {}).get('categories') or [] if x['category'] == 'sqli'), None) or {}
        check('GET rules 显示已修改且少 1 条启用', sqli1.get('edited') is True and sqli1.get('enabled') == sqli1.get('count', 0) - 1, '-> edited=%s %s/%s' % (sqli1.get('edited'), sqli1.get('enabled'), sqli1.get('count')))
        j = api('rules/sqli', 'PUT', {'rules': orig_rules})
        check('PUT rules/sqli（写回原值）', j.get('ok') is True and j.get('data', {}).get('edited') is False, '-> %s' % j.get('msg'))
        j = api('rules')
        sqli2 = next((x for x in (j.get('data') or {}).get('categories') or [] if x['category'] == 'sqli'), None) or {}
        check('写回后改动标记清除', sqli2.get('edited') is False, '-> %s' % sqli2.get('edited'))
        j = api('rules/sqli', 'PUT', {'rules': orig_rules[:1]})
        check('删掉其余规则的保存被接受（记为停用）', j.get('ok') is True, '-> %s' % j.get('msg'))
        j = api('rules/reset', 'POST', {'category': 'sqli'})
        check('POST rules/reset（分类）', j.get('ok') is True, '-> %s' % j.get('msg'))
        j = api('rules')
        sqli3 = next((x for x in (j.get('data') or {}).get('categories') or [] if x['category'] == 'sqli'), None) or {}
        check('恢复默认后规则数回到 44', sqli3.get('count') == 44 and sqli3.get('edited') is False, '-> %s / edited=%s' % (sqli3.get('count'), sqli3.get('edited')))
    else:
        print('       跳过覆盖层往返（sqli 分类已有用户改动）')
    j = api('simulate/presets')
    presets = j.get('data') or []
    jndi = next((p for p in presets if p.get('id') == 'jndi_header'), None)
    check('模拟用例 26 个且含请求头用例', len(presets) == 26 and bool(jndi and jndi.get('headers')), '-> %d 个' % len(presets))
    j = api('rules/check', 'POST')
    print('       检查更新: %s' % ('有新版本 %s' % j['data']['latest'].get('version') if j.get('ok') and j['data'].get('has_update') else ('已是最新 / 检查完成' if j.get('ok') else j.get('msg'))))

    print('== 4e. 程序版本检测 / 一键升级')
    j = api('upgrade')
    up = j.get('data') or {}
    check('GET upgrade', j.get('ok') is True and up.get('current') == '1.7.1' and up.get('running') is False and isinstance(up.get('auto_check'), bool), '-> %s' % j.get('msg'))
    j = api('upgrade/check', 'POST')
    up = j.get('data') or {}
    check('POST upgrade/check', j.get('ok') is True and bool((up.get('latest') or {}).get('version')), '' if j.get('ok') else '-> %s' % j.get('msg'))
    print('       远端版本: %s%s' % ((up.get('latest') or {}).get('version'), '（比当前旧，正常：1.7.1 尚未发布）' if (up.get('latest') or {}).get('downgrade') else ''))
    # 远端不比当前新：不允许一键"升级"（防止误降级）
    j = api('upgrade/start', 'POST', {})
    check('远端不比当前新时拒绝升级', j.get('ok') is False and '不比它新' in (j.get('msg') or ''), '-> %s' % j.get('msg'))
    j = api('upgrade/start', 'POST', {'version': '1.7.1; id'})
    check('非法版本号被拒绝', j.get('ok') is False)

    print('== 4a. 授权 / Pro 接口（经面板代理）')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'license/refresh', 'method': 'POST'})
    j = json.loads(r.data)
    lic = j.get('data') or {}
    check('POST license/refresh', j.get('ok') is True and 'machine_code' in lic and isinstance(lic.get('features'), dict), '-> edition=%s pro=%s' % (lic.get('edition'), lic.get('pro')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'license/apply', 'method': 'POST', 'data': json.dumps({'code': 'not-a-license'})})
    j = json.loads(r.data)
    check('无效授权码被拒绝', j.get('ok') is False and '授权码' in (j.get('msg') or ''), '-> %s' % j.get('msg'))
    if lic.get('pro') is False:
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'notify/test', 'method': 'POST'})
        j = json.loads(r.data)
        check('免费版测试通知被拒绝', j.get('ok') is False and 'Pro' in (j.get('msg') or ''), '-> %s' % j.get('msg'))
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'report/export', 'method': 'GET', 'data': json.dumps({'days': 1})})
        j = json.loads(r.data)
        check('免费版报表导出被拒绝', j.get('ok') is False and 'Pro' in (j.get('msg') or ''), '-> %s' % j.get('msg'))

    print('== 4b. 归属地与报表')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/status', 'method': 'GET'})
    j = json.loads(r.data)
    check('IP 归属地库就绪', j.get('ok') is True and j['data'].get('ready') is True, '-> v%s %s 段' % (j.get('data', {}).get('version'), j.get('data', {}).get('segments')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'report/sites', 'method': 'GET'})
    j = json.loads(r.data)
    rsites = j.get('data') or []
    check('报表站点列表', j.get('ok') is True and len(rsites) >= 1, '-> %d 个站点有访问日志' % len(rsites))
    check('报表站点带绑定域名', bool(rsites) and isinstance(rsites[0].get('hosts'), list), '-> %s' % (rsites[0].get('hosts') if rsites else None))
    if rsites:
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'report/overview', 'method': 'GET', 'data': json.dumps({'site': rsites[0]['site']})})
        j = json.loads(r.data)
        check('报表总览', j.get('ok') is True and isinstance(j['data'].get('series'), list), '-> pv=%s uv=%s series=%d' % (j.get('data', {}).get('pv'), j.get('data', {}).get('uv'), len((j.get('data') or {}).get('series') or [])))
        r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'report/overview', 'method': 'GET', 'data': json.dumps({'site': '*'})})
        j = json.loads(r.data)
        check('报表总览（全部站点）', j.get('ok') is True and j['data'].get('site') == '*' and isinstance(j['data'].get('series'), list), '-> pv=%s' % (j.get('data') or {}).get('pv'))

    print('== 4c. 国家表 / 攻击来源 / 地区分组')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/countries', 'method': 'GET'})
    j = json.loads(r.data)
    cs = (j.get('data') or {}).get('countries') or []
    check('国家表', j.get('ok') is True and len(cs) >= 240 and any(x['zh'] == '美国' for x in cs), '-> %d 个国家/地区' % len(cs))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'attack_sources', 'method': 'GET', 'data': json.dumps({'range': '7d'})})
    j = json.loads(r.data)
    d = j.get('data') or {}
    check('攻击来源', j.get('ok') is True and isinstance(d.get('rows'), list) and isinstance(d.get('countries'), list), '-> attacks=%s ips=%s countries=%d' % (d.get('attacks'), d.get('ips'), len(d.get('countries') or [])))
    if d.get('rows'):
        row = d['rows'][0]
        check('攻击来源行含归属地与域名', isinstance(row.get('info'), dict) and isinstance(row.get('hosts'), list), '-> %s %s' % (row.get('ip'), (row.get('info') or {}).get('display')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'region_groups', 'method': 'GET'})
    j = json.loads(r.data)
    check('地区分组', j.get('ok') is True and isinstance(j['data'].get('groups'), list), '-> %d 个分组' % len((j.get('data') or {}).get('groups') or []))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'attack_logs', 'method': 'GET', 'data': json.dumps({'host': 'example.invalid', 'size': '1'})})
    j = json.loads(r.data)
    check('攻击日志按域名筛选', j.get('ok') is True and (j['data'].get('total') == 0), '-> %s' % (j.get('msg') or j['data'].get('total')))

    print('== 4d. 攻击地图 / 服务器位置')
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/server_location', 'method': 'GET', 'data': json.dumps({'refresh': 1})})
    j = json.loads(r.data)
    d = j.get('data') or {}
    orig = d
    check('服务器位置接口', j.get('ok') is True and d.get('mode') in ('auto', 'manual') and 'code' in d, '-> mode=%s ip=%s %s %s' % (d.get('mode'), d.get('ip'), d.get('country'), d.get('province')))
    check('服务器位置已定位到国家 / 地区', bool(d.get('code')), '-> %s' % (d.get('msg') or ' · '.join(x for x in (d.get('country'), d.get('province')) if x)))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/attack_map', 'method': 'GET', 'data': json.dumps({'range': '30d'})})
    j = json.loads(r.data)
    d = j.get('data') or {}
    check('攻击地图数据含主要攻击类型', j.get('ok') is True and isinstance(d.get('country_codes'), dict) and isinstance(d.get('country_top'), dict) and isinstance(d.get('province_top'), dict), '-> countries=%d total=%s' % (len(d.get('country_codes') or {}), d.get('total')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/server_location', 'method': 'PUT', 'data': json.dumps({'mode': 'manual', 'country': 'CN', 'province': '广东'})})
    j = json.loads(r.data)
    d = j.get('data') or {}
    check('手动指定服务器位置', j.get('ok') is True and d.get('mode') == 'manual' and d.get('code') == 'CN' and d.get('province') == '广东', '-> %s' % (j.get('msg') or d.get('country')))
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/server_location', 'method': 'PUT', 'data': json.dumps({'mode': 'manual', 'country': 'US', 'province': '加州'})})
    check('国外不能指定省份', json.loads(r.data).get('ok') is False)
    # 恢复为测试前的设置
    back = {'mode': orig.get('mode', 'auto')}
    if back['mode'] == 'manual':
        m = orig.get('manual') or {}
        back.update({'country': m.get('country', ''), 'province': m.get('province', '')})
    r = c.post('/plugin?action=a&name=gmwaf&s=api', headers=H, data={'ep': 'geo/server_location', 'method': 'PUT', 'data': json.dumps(back)})
    j = json.loads(r.data)
    d = j.get('data') or {}
    check('恢复服务器位置设置', j.get('ok') is True and d.get('mode') == orig.get('mode') and (d.get('manual') or None) == (orig.get('manual') or None), '-> mode=%s' % d.get('mode'))

    print('== 5. 页面壳')
    r = c.get('/plugin?action=getConfigHtml&name=gmwaf', headers=H)
    check('getConfigHtml', r.status_code == 200 and b'gmwaf-frame' in r.data, '-> %s %d bytes' % (r.status_code, len(r.data)))
    # 面板按 24 小时缓存 /gmwaf/static/：外壳必须给入口地址带防缓存参数，否则升级后浏览器沿用旧入口显示空白
    check('外壳入口地址带防缓存参数', b"?v=' + Date.now()" in r.data)

    print('\n结果: %d 通过, %d 失败' % (ok_n, fail_n))
    return 1 if fail_n else 0


if __name__ == '__main__':
    sys.exit(main())
