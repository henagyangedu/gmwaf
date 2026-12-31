# -*- coding: utf-8 -*-
# GmWaf 宝塔面板插件入口
#
# 面板通过 /plugin?action=a&name=gmwaf&s=<方法> 调用本文件中的方法（已登录面板即有权限）。
# 本插件只做"薄代理"：把控制台 SPA 的请求转发给本机守护进程 gmwafd（127.0.0.1:6886，Bearer token），
# 并把面板登录用户名带给守护进程写操作日志。所有业务逻辑在 gmwafd 中实现。
#
# 兼容面板自带 Python 3.7 环境，仅依赖面板已有的 public / requests / flask。

import os
import re
import json

BASE = '/www/server/gmwaf'
DAEMON_CONF = os.path.join(BASE, 'conf', 'daemon.json')
# 允许转发到守护进程的接口路径（两级以内的小写字母/数字/下划线），杜绝任意 URL
EP_RE = re.compile(r'^[a-z0-9_]+(/[a-z0-9_]+)?$')


class gmwaf_main:

    def __init__(self):
        self._cfg = None
        self._cfg_mtime = 0

    # ------------------------------------------------------------------
    # 内部：读取守护进程配置（token 变更后自动重载）
    # ------------------------------------------------------------------
    def _daemon(self):
        try:
            mt = os.stat(DAEMON_CONF).st_mtime
            if self._cfg is None or mt != self._cfg_mtime:
                with open(DAEMON_CONF) as f:
                    self._cfg = json.load(f)
                self._cfg_mtime = mt
        except Exception as ex:
            raise RuntimeError('读取守护进程配置失败: %s' % ex)
        return self._cfg

    def _user(self):
        try:
            from flask import session
            return session.get('username') or 'panel'
        except Exception:
            return 'panel'

    # 操作者的真实 IP：带给守护进程写操作日志，并在控制台"开放时间 → 例外 IP"里用于快速添加当前 IP
    def _client_ip(self):
        try:
            import public
            ip = public.get_client_ip()
            if ip:
                return str(ip).strip()
        except Exception:
            pass
        try:
            from flask import request
            return (request.remote_addr or '').strip()
        except Exception:
            return ''

    def _call(self, method, ep, data=None, timeout=90):
        import requests
        cfg = self._daemon()
        url = 'http://%s/api/%s' % (cfg.get('listen', '127.0.0.1:6886'), ep)
        headers = {'Authorization': 'Bearer %s' % cfg.get('token', ''), 'X-WAF-User': self._user()}
        client = self._client_ip()
        if client:
            headers['X-WAF-Client'] = client
        if method == 'GET':
            r = requests.get(url, params=data if isinstance(data, dict) else None, headers=headers, timeout=timeout)
        else:
            r = requests.request(method, url, json=data, headers=headers, timeout=timeout)
        try:
            return r.json()
        except Exception:
            return {'ok': False, 'msg': '守护进程返回异常(HTTP %d): %s' % (r.status_code, (r.text or '')[:200])}

    # ------------------------------------------------------------------
    # 对前端暴露的统一接口：POST /plugin?action=a&name=gmwaf&s=api
    #   ep      接口路径，如 attack_logs / global / sites/sync
    #   data    JSON 字符串（可空）
    #   method  GET|POST|PUT|DELETE（可空，默认：有 data 为 POST，否则 GET）
    # ------------------------------------------------------------------
    def api(self, args):
        ep = (getattr(args, 'ep', '') or '').strip().strip('/')
        if not EP_RE.match(ep):
            return {'ok': False, 'msg': '非法接口: %r' % ep}
        raw = getattr(args, 'data', None)
        data = None
        # 面板会给未传入的参数补默认值 []（list），视为空
        if raw not in (None, '', 'undefined', []):
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
            except Exception:
                return {'ok': False, 'msg': '数据不是合法的 JSON'}
        if data in ([], {}):
            data = None
        method = (getattr(args, 'method', '') or '').upper()
        if method not in ('GET', 'POST', 'PUT', 'DELETE'):
            method = 'POST' if data is not None else 'GET'
        try:
            return self._call(method, ep, data)
        except Exception as ex:
            return {'ok': False, 'msg': '守护进程(gmwafd)不可达，请确认服务已启动: %s' % ex, 'daemon_down': True}

    # 控制台页面壳：被面板"设置"按钮加载（也可用 index.html 文件方式）
    def index(self, args):
        return self.get_config(None)

    def get_config(self, args):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html')
        try:
            with open(p, encoding='utf-8') as f:
                return f.read()
        except Exception as ex:
            return '<div style="padding:20px;color:#f56c6c">插件页面加载失败: %s</div>' % ex

    # 插件状态（供面板展示或排障）：POST /plugin?action=a&name=gmwaf&s=status
    def status(self, args):
        try:
            return self._call('GET', 'status', timeout=10)
        except Exception as ex:
            return {'ok': False, 'msg': str(ex), 'daemon_down': True}
