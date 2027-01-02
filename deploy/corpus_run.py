#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GmWaf 规则回归语料执行器。

对预检（deploy/precheck.sh）启动的临时 nginx 实例逐条发送 deploy/corpus.json 里的请求，再从事件日志核对
每条请求是否被拦截、命中了哪条规则。每条请求的查询串开头带 __c=<序号> 标记，事件里的 uri 据此对账。

用法：corpus_run.py --url http://127.0.0.1:18999 --secret <测试密钥> --events <事件目录> --level <防御等级>
                  [--corpus deploy/corpus.json] [--json 结果.json] [--filter 关键字]
退出码：应拦截的没拦截、或等级 1 / 2 下误拦正常请求 → 1（等级 3 严格模式下的误拦只统计）
"""
import argparse
import glob
import http.client
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit

DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'


def load_corpus(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)['cases']


def build_request(case, idx):
    path = case['path']
    marker = '__c=%d' % idx
    path = path.replace('?', '?' + marker + '&', 1) if '?' in path else path + '?' + marker
    body = case.get('body', '')
    if case.get('pad'):
        body = body.replace('{PAD}', 'A' * int(case['pad']))
    headers = {'Host': 'waf-precheck.local', 'User-Agent': case.get('ua') or DEFAULT_UA, 'Accept': '*/*'}
    if case.get('content_type'):
        headers['Content-Type'] = case['content_type']
    for k, v in (case.get('headers') or {}).items():
        headers[k] = v
    return case.get('method', 'GET'), path, headers, body


def send(conn, method, path, headers, body, secret):
    h = dict(headers)
    h['X-GmWaf-Test'] = secret
    data = body.encode('utf-8') if body else None
    if data is not None:
        h['Content-Length'] = str(len(data))
    try:
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        resp.read(2048)
        return resp.status
    except Exception as e:  # 连接被重置 / 超时：当作一次失败的状态码
        try:
            conn.close()
        except Exception:
            pass
        return 'ERR:%s' % type(e).__name__


def load_events(events_dir):
    """事件目录 → {标记序号: 事件}（同一请求取最后一条非 engine_error 的事件）"""
    found = {}
    for name in sorted(glob.glob(os.path.join(events_dir, '*.jsonl'))):
        with open(name, encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                m = re.search(r'(?:\?|&)__c=(\d+)(?:&|$)', ev.get('uri', ''))
                if not m:
                    continue
                if ev.get('cat') == 'engine_error':
                    continue
                found[int(m.group(1))] = ev
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--url', required=True)
    ap.add_argument('--secret', required=True)
    ap.add_argument('--events', required=True)
    ap.add_argument('--level', type=int, required=True, help='当前防御等级（1/2/3）')
    ap.add_argument('--corpus', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus.json'))
    ap.add_argument('--json', help='把逐条结果写到这个文件')
    ap.add_argument('--filter', help='只跑 id / desc 含关键字的用例')
    ap.add_argument('--wait', type=float, default=3.0, help='发送完等待事件刷盘的秒数')
    a = ap.parse_args()

    cases = load_corpus(a.corpus)
    if a.filter:
        cases = [c for c in cases if a.filter in c['id'] or a.filter in c.get('desc', '')]
    u = urlsplit(a.url)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
    results = []
    for i, c in enumerate(cases):
        method, path, headers, body = build_request(c, i)
        status = send(conn, method, path, headers, body, a.secret)
        results.append({'idx': i, 'case': c, 'status': status, 'bytes': len(body)})
    time.sleep(a.wait)
    events = load_events(a.events)

    level = a.level
    missed, fps, strict_fps, cat_mismatch, errors = [], [], [], [], []
    hit_rules = {}
    per_cat = {}
    for r in results:
        c, ev = r['case'], events.get(r['idx'])
        caught = r['status'] == 403 or (ev is not None and bool(ev.get('rule')))
        r['caught'], r['event'] = caught, ev
        if isinstance(r['status'], str):
            errors.append(c['id'])
        if c['kind'] == 'attack':
            expect = c['level'] <= level
            r['expect'] = expect
            if caught:
                if ev:
                    hit_rules.setdefault(ev.get('cat', '?'), set()).add(ev.get('rule', ''))
                    if ev.get('cat') and ev['cat'] != c.get('cat'):
                        cat_mismatch.append('%s(%s→%s)' % (c['id'], c.get('cat'), ev['cat']))
                per_cat[c.get('cat', '?')] = per_cat.get(c.get('cat', '?'), 0) + 1
            elif expect:
                missed.append(c['id'])
        else:
            if caught:
                fps.append('%s(%s)' % (c['id'], (ev or {}).get('rule', r['status'])))
    if level >= 3:
        strict_fps, fps = fps, []
    attacks = [r for r in results if r['case']['kind'] == 'attack' and r.get('expect')]
    benign = [r for r in results if r['case']['kind'] == 'benign']
    n_hit = sum(1 for r in attacks if r['caught'])
    n_fp = len(fps)
    distinct = sum(len(v) for v in hit_rules.values())

    print('  等级 %d：攻击 %d 条，拦截 %d，漏拦 %d；正常 %d 条，误拦 %d；命中 %d 条不同规则' % (
        level, len(attacks), n_hit, len(missed), len(benign), n_fp, distinct))
    print('  分类命中: ' + ', '.join('%s %d' % (k, v) for k, v in sorted(per_cat.items())))
    if missed:
        print('  漏拦: ' + ' '.join(missed))
    if fps:
        print('  误拦: ' + ' '.join(fps))
    if strict_fps:
        print('  严格模式(等级3)误拦: ' + ' '.join(strict_fps))
    if cat_mismatch:
        print('  分类不符(信息): ' + ' '.join(cat_mismatch))
    if errors:
        print('  请求异常: ' + ' '.join(errors))
    # 等级高于预期（更严格的规则才会拦）的用例被拦也记一下，便于观察规则等级分布
    early = [r['case']['id'] for r in results if r['case']['kind'] == 'attack' and not r.get('expect') and r['caught']]
    if early:
        print('  高等级用例提前命中(信息): ' + ' '.join(early))
    if a.json:
        out = {'level': level, 'attacks': len(attacks), 'hit': n_hit, 'missed': missed, 'fps': fps, 'strict_fps': strict_fps,
               'distinct_rules': distinct, 'rules': {k: sorted(v) for k, v in hit_rules.items()},
               'results': [{'id': r['case']['id'], 'kind': r['case']['kind'], 'level': r['case'].get('level'), 'status': r['status'],
                            'caught': r['caught'], 'rule': (r['event'] or {}).get('rule'), 'cat': (r['event'] or {}).get('cat'),
                            'scope': (r['event'] or {}).get('scope'), 'matched': (r['event'] or {}).get('matched')} for r in results]}
        with open(a.json, 'w', encoding='utf-8') as f:
            json.dump(out, f, ensure_ascii=False, indent=1)
    return 1 if (missed or fps or errors) else 0


if __name__ == '__main__':
    sys.exit(main())
