-- gmwaf :: tests/run.lua  纯 Lua 单元测试（在服务器上用 luajit 运行：luajit tests/run.lua）
-- 通过 ngx 桩对象测试不依赖 nginx 运行时的模块：json / util / ip / decoder / config(加载) / region / engine(观察模式与拦截)。
-- 正则规则的实际匹配在 nginx 内由 precheck.sh 覆盖。

package.path = './engine/lib/?.lua;./engine/vendor/?.lua;' .. package.path
WAF_BASE = arg[1] or '/www/server/gmwaf'

-- ---------------------------------------------------------------------
-- ngx 桩
-- ---------------------------------------------------------------------
local function new_dict()
    local d = { data = {} }
    function d:get(k) local v = self.data[k]; if v and v.exp and v.exp < os.time() then self.data[k] = nil; return nil end; return v and v.v end
    -- 带 ttl 的键记录过期时间（真实实现按秒过期）；expire 为 0 表示永不过期
    local function ttl_of(ttl) if ttl and ttl > 0 then return os.time() + ttl end return nil end
    function d:set(k, v, ttl) self.data[k] = { v = v, exp = ttl_of(ttl) } return true end
    -- 与线上 ngx_lua 一致：键已存在时 add 返回 false, "exists"（不是 nil）；首次 incr 结果为 init + n
    function d:add(k, v, ttl) if self.data[k] then return false, 'exists', false end self.data[k] = { v = v, exp = ttl_of(ttl) } return true, false, false end
    function d:delete(k) self.data[k] = nil end
    -- 与真实实现一致：键不存在时结果为 init + n（在线上实测 incr(k,1,0) 首次返回 1）
    function d:incr(k, n, init) local e = self.data[k]; if not e then if init == nil then return nil, 'not found' end local v = init + n; self.data[k] = { v = v }; return v end e.v = e.v + n; return e.v end
    -- expire 只有 resty.core 提供（缺少该库的旧版 ngx_lua 上会报错），引擎不得使用：这里直接抛错，便于单测发现
    function d:expire() error('shdict:expire 仅 resty.core 提供，引擎不能使用') end
    function d:llen(k) local q = self.data[k]; return q and #q or 0 end
    function d:lpush(k, v) local q = self.data[k]; if not q then q = {}; self.data[k] = q end table.insert(q, 1, v) return 1 end
    function d:rpop(k) local q = self.data[k]; if not q or #q == 0 then return nil end return table.remove(q) end
    return d
end
-- 同名的共享字典始终是同一个对象（各模块在加载时各自取一次）
local dicts = {}
ngx = {
    now = function() return os.time() + 0.5 end,
    md5 = function(s) return 'md5(' .. s .. ')' end,
    log = function() end,
    ERR = 4, CRIT = 5, HTTP_OK = 200, HTTP_MOVED_TEMPORARILY = 302,
    shared = setmetatable({}, { __index = function(_, k) if not dicts[k] then dicts[k] = new_dict() end return dicts[k] end }),
    worker = { id = function() return 0 end, count = function() return 1 end, pid = function() return 1 end, pids = function() return { 1 } end },
    timer = { at = function() return true end },
    config = { ngx_lua_version = 10024 },
    re = { match = function() return nil end, find = function() return nil end },
    req = { get_method = function() return 'GET' end },
    var = {}, exit = function() end, say = function() end,
}
jit = { version = 'test' }

-- ---------------------------------------------------------------------
-- 测试框架
-- ---------------------------------------------------------------------
local passed, failed = 0, 0
local function eq(a, b, msg)
    if a == b then passed = passed + 1 else failed = failed + 1; print(('  FAIL %s\n    got: %s\n    exp: %s'):format(msg, tostring(a), tostring(b))) end
end
local function section(name) print('== ' .. name) end

-- ---------------------------------------------------------------------
-- json
-- ---------------------------------------------------------------------
section('json')
local json = require('json')
local enc = json.encode({ a = 1, b = 'x"y\\z', c = { 1, 2, 3 }, d = true, e = { f = '中文' }, g = 'line\nbreak' })
local dec = json.decode(enc)
eq(dec.a, 1, 'json number'); eq(dec.b, 'x"y\\z', 'json string escapes'); eq(#dec.c, 3, 'json array'); eq(dec.d, true, 'json bool'); eq(dec.e.f, '中文', 'json unicode')
eq(dec.g, 'line\nbreak', 'json newline')
eq(json.decode('{"u":"\\u003cscript\\u003e"}').u, '<script>', 'json \\u decode')
eq(json.decode('[1,2,3]')[2], 2, 'json array decode')
eq(select(2, json.decode('{bad')):find('expected key at 2', 1, true) ~= nil, true, 'json error pos')
eq(json.encode('\255\254abc'):find('?', 1, true) ~= nil, true, 'json invalid utf8 sanitized')
eq(json.encode(3.5), '3.5', 'json float'); eq(json.encode(10), '10', 'json int')

-- ---------------------------------------------------------------------
-- util
-- ---------------------------------------------------------------------
section('util')
local util = require('util')
eq(util.url_decode('a%20b%2Fc+d', true), 'a b/c d', 'url_decode plus')
eq(util.url_decode('%u003cscript%u003e', false), '<script>', 'url_decode %u')
eq(util.url_decode('100%25', false), '100%', 'url_decode malformed kept')
eq(util.html_unescape('&#x3C;script&#62;'), '<script>', 'html_unescape hex')
eq(util.html_unescape('&lt;b&gt;&amp;&quot;'), '<b>&"', 'html_unescape named')
eq(util.get_ext('/a/b/c.Style.CSS?v=1'), 'css', 'get_ext lowercase')
eq(util.get_ext('/a/b/noext'), '', 'get_ext none')
eq(util.fnv1a(''), 0x811c9dc5, 'fnv1a empty')
eq(util.fnv1a('a'), 0xe40c292c, 'fnv1a a')
eq(util.fnv1a('foobar'), 0xbf9cf968, 'fnv1a foobar')
eq(util.truncate('abcdef', 3), 'abc...', 'truncate')

-- ---------------------------------------------------------------------
-- ip
-- ---------------------------------------------------------------------
section('ip')
local ip = require('ip')
eq(ip.ipv4_to_num('1.2.3.4'), 0x01020304, 'ipv4_to_num')
eq(ip.ipv4_to_num('256.1.1.1'), nil, 'ipv4 invalid')
local bin, ver = ip.ip_to_bin('::ffff:1.2.3.4'); eq(ver, 4, 'ipv4-mapped version'); eq(#bin, 16, 'bin len')
eq((ip.ip_to_bin('2001:db8::1')), ('\32\1\13\184' .. string.rep('\0', 11) .. '\1'), 'ipv6 bin')
eq(ip.parse_entry('10.0.0.0/8').kind, 'v4cidr', 'cidr parse')
eq(ip.parse_entry('1.2.3.4').kind, 'v4num', 'host parse')
eq(ip.parse_entry('2001:db8::/32').kind, 'v6cidr', 'v6 cidr parse')
eq(ip.parse_entry('bad'), nil, 'bad parse')
local m = ip.build_matcher({ { ip = '10.0.0.0/8' }, { ip = '1.2.3.4' }, { ip = '2001:db8::/32' }, { ip = '9.9.9.9', expire = os.time() - 10 } })
eq(m.count, 4, 'matcher count'); eq(#m.bad, 0, 'matcher bad')
eq(ip.match(m, ip.ipv4_to_num('10.1.2.3')) ~= nil, true, 'cidr match')
eq(ip.match(m, ip.ipv4_to_num('11.1.2.3')), nil, 'cidr no match')
eq(ip.match(m, ip.ipv4_to_num('1.2.3.4')) ~= nil, true, 'exact match')
eq(ip.match(m, nil, ip.ip_to_bin('2001:db8::ffff')) ~= nil, true, 'v6 prefix match')
eq(ip.match(m, ip.ipv4_to_num('9.9.9.9'), nil, os.time()), nil, 'expired ignored')
eq(ip.match(m, ip.ipv4_to_num('9.9.9.9'), nil, os.time() - 100) ~= nil, true, 'not yet expired matches')
-- 字符串条目（全局 trusted_proxies 的格式）
local tm = ip.build_matcher({ '127.0.0.1', '10.0.0.0/8', 'bad-ip' })
eq(tm.count, 2, 'string entries count'); eq(#tm.bad, 1, 'string entries bad')
eq(ip.match(tm, ip.ipv4_to_num('127.0.0.1')) ~= nil, true, 'string exact match')
eq(ip.match(tm, ip.ipv4_to_num('10.9.9.9')) ~= nil, true, 'string cidr match')
eq(ip.match(tm, ip.ipv4_to_num('8.8.8.8')), nil, 'string no match')
eq(ip.match(m, ip.ipv4_to_num('10.1.2.3')) ~= nil, true, 'match uses ngx.now by default')
eq(ip.prefix_eq(ip.ip_to_bin('2001:db8::1'), ip.ip_to_bin('2001:db8::2'), 32), true, 'prefix_eq')

-- ---------------------------------------------------------------------
-- decoder
-- ---------------------------------------------------------------------
section('decoder')
local decoder = require('decoder')
eq(decoder.normalize_path('/a/./b/../c//d/'), '/a/c/d', 'normalize path')
eq(decoder.normalize_path('/%2e%2e/%2e%2e/etc/passwd'), '/etc/passwd', 'normalize decoded traversal')
eq(decoder.normalize_path('/a/b%00c'), '/a/bc', 'normalize strips NUL')
eq(decoder.normalize_path('// Double//'), '/Double', 'normalize strips spaces')
local hay, pairs_list = decoder.parse_pairs('id=1&kw=a%27%20or%20%271%27%3D%271&q=%3Cscript%3E&empty=&x=%2527')
eq(#pairs_list, 5, 'pairs count')
eq(pairs_list[1].k, 'id', 'pair key'); eq(pairs_list[1].v, '1', 'pair value')
eq(hay:find("kw=a' or '1'='1", 1, true) ~= nil, true, 'hay has decoded sql')
eq(hay:find('<script>', 1, true) ~= nil, true, 'hay has decoded xss')
eq(hay:find("x=%27\nx='", 1, true) ~= nil, true, 'hay has single+double decoded forms')
local hay2, pl2, skipped = decoder.parse_pairs('content=%3Cscript%3E&id=1', 512, { content = true })
eq(#pl2, 1, 'param whitelist skip'); eq(skipped, 1, 'skipped count'); eq(hay2:find('<script>', 1, true), nil, 'whitelisted param not in hay')
local ck = decoder.parse_cookies('a=1; sid=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E')
eq(ck:find('onerror=alert(1)', 1, true) ~= nil, true, 'cookie decoded')
eq(decoder.json_unescape('{\"a\":\"\\u003cscript\\u003e\"}'), '{"a":"<script>"}', 'json_unescape')
-- 请求头 haystack：名称小写、值解码；Cookie / User-Agent / 测试头不在此列；重复头合并
do
    local saved = ngx.req.get_headers
    ngx.req.get_headers = function()
        return { ['X-Api-Version'] = '${jndi:%20ldap://x}', cookie = 'a=1', ['user_agent'] = 'ua', ['x_gmwaf_test'] = 'secret', accept = { 'text/html', '*/*' } }
    end
    local hh = decoder.header_hay(8192)
    eq(hh:find('x-api-version: ${jndi: ldap://x}', 1, true) ~= nil, true, 'header hay decoded')
    eq(hh:find('accept: text/html', 1, true) ~= nil and hh:find('accept: */*', 1, true) ~= nil, true, 'header hay multi-value')
    eq(hh:find('cookie', 1, true), nil, 'header hay excludes cookie')
    eq(hh:find('user-agent', 1, true), nil, 'header hay excludes user-agent')
    eq(hh:find('secret', 1, true), nil, 'header hay excludes test header')
    ngx.req.get_headers = function() error('boom') end
    eq(decoder.header_hay(8192), '', 'header hay fails open')
    ngx.req.get_headers = saved
end

-- ---------------------------------------------------------------------
-- config（加载真实目录，若有）
-- ---------------------------------------------------------------------
section('config')
local ok, err = pcall(function()
    local config = require('config')
    local cfg, lerr = config.get()
    if not cfg then error('config load failed: ' .. tostring(lerr)) end
    eq(type(cfg.global), 'table', 'global loaded')
    eq(type(cfg.hosts), 'table', 'hosts map')
    eq(type(cfg.groups), 'table', 'region groups table')
    eq(cfg.global.defense_level >= 1 and cfg.global.defense_level <= 3, true, 'defense level clamped')
    eq(cfg.categories.sqli ~= nil, true, 'sqli rules compiled')
    eq(cfg.categories.sqli.count > 0, true, 'sqli rules count > 0')
    for i, e in ipairs(cfg.errors or {}) do print('    config error: ' .. tostring(e)) end
    eq(#cfg.errors, 0, 'no config errors')
    eq(#cfg.invalid, 0, 'no invalid rules')
    local total = 0
    for _, c in pairs(cfg.categories) do total = total + c.count end
    print('    rules loaded: ' .. total .. ' in ' .. (function() local n = 0; for _ in pairs(cfg.categories) do n = n + 1 end; return n end)() .. ' categories; sites: ' .. #cfg.sites)
    for cat, c in pairs(cfg.categories) do
        if c.prefilter_err then eq(c.prefilter_err, nil, 'prefilter valid for ' .. cat) end
    end
    -- 规则正则语法检查（用 string.find 无法验证 PCRE；此处仅检查非空与长度）
    for cat, c in pairs(cfg.categories) do
        for _, r in ipairs(c.rules) do eq(type(r.pat) == 'string' and #r.pat > 0, true, cat .. '/' .. r.id .. ' pattern') end
    end
    -- 地区列表已规范化（去空白、去空项、去重）
    for _, s in ipairs(cfg.sites) do
        if type(s.region) == 'table' then
            for _, a in ipairs(s.region.areas or {}) do eq(a, (a:gsub('^%s*(.-)%s*$', '%1')), 'site ' .. s.name .. ' region area trimmed') end
        end
    end
    -- 热加载：修改全局 CC / 自动封禁后，未单独配置的站点必须跟着变（默认表不能被首次加载的值污染）
    -- 只在 GMWAF_TEST_CONF 指向的临时目录里进行（lint.sh 设置）；默认站点列表为空时临时写入两个站点
    if type(os.getenv('GMWAF_TEST_CONF')) == 'string' then
        local conf_dir = os.getenv('GMWAF_TEST_CONF')
        local function bump(tag)
            local v = io.open(conf_dir .. '.version', 'wb')
            v:write(tag .. '-' .. tostring(os.time()) .. '-' .. tostring(math.random(100000)))
            v:close()
        end
        local sites_path = conf_dir .. 'sites.json'
        local sites_orig = config.read_file(sites_path)
        local temp_sites = #cfg.sites == 0
        if temp_sites then
            local f0 = io.open(sites_path, 'wb')
            f0:write(json.encode({ version = 1, sites = { { name = 'site-a.test' }, { name = 'site-b.test' } } }))
            f0:close()
            bump('sites')
            cfg = config.force_reload()
            eq(#cfg.sites, 2, 'temporary sites loaded for hot-reload test')
        end
        local path = conf_dir .. 'global.json'
        local orig = config.read_file(path)
        local doc = json.decode(orig)
        local before = cfg.sites[1].cc.threshold
        doc.cc.threshold = before == 777 and 778 or 777
        doc.auto_ban.threshold = 55
        local f2 = io.open(path, 'wb')
        f2:write(json.encode(doc))
        f2:close()
        bump('test')
        local cfg2 = config.force_reload()
        eq(cfg2 ~= nil and cfg2.sites[1].cc.threshold or nil, doc.cc.threshold, 'site cc threshold follows global after reload')
        eq(cfg2 ~= nil and cfg2.sites[1].auto_ban.threshold or nil, 55, 'site auto_ban threshold follows global after reload')
        -- 改回去再加载一次，确认不是只在第一次变化时生效
        local f3 = io.open(path, 'wb')
        f3:write(orig)
        f3:close()
        bump('test2')
        local cfg3 = config.force_reload()
        eq(cfg3 ~= nil and cfg3.sites[1].cc.threshold or nil, before, 'site cc threshold restored after reload')
        eq(cfg3 ~= nil and cfg3.sites[2] and cfg3.sites[2].cc.threshold or before, before, 'all sites follow global cc')
        if temp_sites then
            local f4 = io.open(sites_path, 'wb')
            f4:write(sites_orig)
            f4:close()
            bump('restore')
            cfg = config.force_reload()
            eq(#cfg.sites, 0, 'temporary sites removed after hot-reload test')
        end
        -- 规则覆盖层（conf/rules-overlay.json）：停用内置规则、修改等级 / 说明、新增规则；删掉文件后恢复出厂规则
        do
            local ov_path = conf_dir .. 'rules-overlay.json'
            local sqli = cfg.categories.sqli
            local n0 = #sqli.rules
            local first = sqli.rules[1].id
            local f6 = io.open(ov_path, 'wb')
            f6:write(json.encode({ version = 1, categories = { sqli = {
                disabled = { first }, edits = { ['sqli-005'] = { level = 3, desc = '改过的说明' } },
                extra = { { id = 'mine-1', pattern = 'zzqqxx', level = 2, desc = '自定义' }, { id = first, pattern = 'ignored', level = 1 } },
            } } }))
            f6:close()
            bump('overlay')
            local cfg6 = config.force_reload()
            local s6 = cfg6.categories.sqli
            eq(#s6.rules, n0 + 1, 'overlay: extra rule appended (id clashing with builtin ignored)')
            eq(#cfg6.invalid, 0, 'overlay: no invalid rules')
            local d_first, e005, mine = nil, nil, nil
            for _, r in ipairs(s6.rules) do
                if r.id == first then d_first = r end
                if r.id == 'sqli-005' then e005 = r end
                if r.id == 'mine-1' then mine = r end
            end
            eq(d_first and d_first.disabled, true, 'overlay: builtin rule disabled')
            eq(e005 and e005.level, 3, 'overlay: level edited')
            eq(e005 and e005.desc, '改过的说明', 'overlay: desc edited')
            eq(mine ~= nil and mine.extra, true, 'overlay: extra rule flagged')
            eq(cfg6.header_rules, true, 'header scope present (rce-009)')
            eq(cfg6.global.inspect.headers, true, 'header inspection on by default')
            eq(cfg6.global.inspect.multipart_scan_size, 16777216, 'multipart scan size default')
            os.remove(ov_path)
            bump('overlay-off')
            local cfg7 = config.force_reload()
            eq(#cfg7.categories.sqli.rules, n0, 'overlay removed: factory rule count restored')
            local d7 = nil
            for _, r in ipairs(cfg7.categories.sqli.rules) do if r.id == first then d7 = r end end
            eq(d7 and d7.disabled, nil, 'overlay removed: rule enabled again')
        end
        -- 品牌阻断页：全局 block.type=brand + brand 字段规范化；站点 block_type / brand（非字符串字段丢弃、未知类型回到跟随全局）
        do
            local doc_b = json.decode(orig)
            doc_b.block = { status = 403, type = 'brand', brand = { title = '品牌标题', logo = 123, color = '#112233', extra = 'x' }, redirect_url = '' }
            local f5 = io.open(path, 'wb')
            f5:write(json.encode(doc_b))
            f5:close()
            local f6 = io.open(sites_path, 'wb')
            f6:write(json.encode({ version = 1, sites = {
                { name = 'brand-a.test', block_type = 'brand', brand = { title = 'A 站', home = '/home' } },
                { name = 'brand-b.test', block_type = 'bad', brand = 'not-a-table' },
            } }))
            f6:close()
            bump('brand')
            local cb = config.force_reload()
            eq(cb ~= nil and cb.global.block.type or nil, 'brand', 'global block type brand kept')
            eq(cb ~= nil and cb.global.block.brand.title or nil, '品牌标题', 'global brand title')
            eq(cb ~= nil and cb.global.block.brand.logo or nil, nil, 'brand non-string field dropped')
            eq(cb ~= nil and cb.global.block.brand.color or nil, '#112233', 'global brand color')
            eq(cb ~= nil and cb.global.block.brand.extra or nil, nil, 'unknown brand field dropped')
            eq(cb ~= nil and cb.sites[1] and cb.sites[1].block_type or nil, 'brand', 'site block_type brand')
            eq(cb ~= nil and cb.sites[1] and cb.sites[1].brand.title or nil, 'A 站', 'site brand title')
            eq(cb ~= nil and cb.sites[1] and cb.sites[1].brand.home or nil, '/home', 'site brand home')
            eq(cb ~= nil and cb.sites[2] and cb.sites[2].block_type or 'x', '', 'unknown site block_type resets to follow global')
            eq(cb ~= nil and cb.sites[2] and cb.sites[2].brand or nil, nil, 'site brand non-table dropped')
            local f7 = io.open(path, 'wb')
            f7:write(orig)
            f7:close()
            local f8 = io.open(sites_path, 'wb')
            f8:write(sites_orig)
            f8:close()
            bump('brand-restore')
            cfg = config.force_reload()
            eq(cfg.global.block.type, json.decode(orig).block.type, 'global block type restored')
        end
        -- 运行模式与停机维护：站点 mode 只接受 block / observe / maintain，其余回到跟随全局；全局 maintain 的文案与放行 IP 规范化
        do
            local doc_m = json.decode(orig)
            doc_m.mode = 'observe'
            doc_m.maintain = { notice = { title = '维护标题', subtitle = 7, extra = 'x' }, exempt = { { ip = '10.0.0.0/8', note = 'office' }, { ip = 'not-an-ip' } } }
            local m1 = io.open(path, 'wb')
            m1:write(json.encode(doc_m))
            m1:close()
            local m2 = io.open(sites_path, 'wb')
            m2:write(json.encode({ version = 1, sites = {
                { name = 'mode-a.test', mode = 'maintain', maintain_until = '1700000000' },
                { name = 'mode-b.test', mode = 'observe' },
                { name = 'mode-c.test', mode = 'bogus' },
                { name = 'mode-d.test', mode = 'block', maintain_until = -5 },
            } }))
            m2:close()
            bump('mode')
            local cm = config.force_reload()
            eq(cm ~= nil and cm.global.mode or nil, 'observe', 'global observe mode')
            eq(cm ~= nil and cm.global.maintain.notice.title or nil, '维护标题', 'maintain notice title')
            eq(cm ~= nil and cm.global.maintain.notice.subtitle or nil, '', 'maintain non-string field becomes empty')
            eq(cm ~= nil and cm.global.maintain.notice.extra or nil, nil, 'maintain unknown notice field dropped')
            eq(cm ~= nil and cm.global.maintain.exempt_m.count or nil, 1, 'maintain exempt entries parsed')
            local bad_maintain = false
            for _, e in ipairs(cm and cm.errors or {}) do if e:find('停机维护的放行 IP', 1, true) then bad_maintain = true end end
            eq(bad_maintain, true, 'maintain unparsable exempt ip reported as config error')
            local by = {}
            for _, s in ipairs(cm and cm.sites or {}) do by[s.name] = s end
            eq(by['mode-a.test'] and by['mode-a.test'].mode or nil, 'maintain', 'site mode maintain kept')
            eq(by['mode-a.test'] and by['mode-a.test'].mode_effective or nil, 'maintain', 'maintain site effective mode maintain')
            eq(by['mode-a.test'] and by['mode-a.test'].maintain_until or nil, 1700000000, 'maintain_until parsed from string')
            eq(by['mode-b.test'] and by['mode-b.test'].mode_effective or nil, 'observe', 'observe site effective mode observe')
            eq(by['mode-c.test'] and by['mode-c.test'].mode or nil, '', 'unknown site mode resets to follow global')
            eq(by['mode-c.test'] and by['mode-c.test'].mode_effective or nil, 'observe', 'site without mode follows global (observe)')
            eq(by['mode-d.test'] and by['mode-d.test'].maintain_until or nil, 0, 'negative maintain_until clamped to 0')
            eq(by['mode-d.test'] and by['mode-d.test'].mode_effective or nil, 'block', 'block site effective mode block')
            eq(cm ~= nil and cm.unknown_site.mode_effective or nil, 'observe', 'unknown site follows global mode')
            eq(cm ~= nil and cm.maintain_exempt_m and cm.maintain_exempt_m.count or nil, 1, 'cfg.maintain_exempt_m built from global exempt list')
            local m3 = io.open(path, 'wb')
            m3:write(orig)
            m3:close()
            local m4 = io.open(sites_path, 'wb')
            m4:write(sites_orig)
            m4:close()
            bump('mode-restore')
            cfg = config.force_reload()
            eq(cfg.global.maintain.notice.title, '', 'maintain notice restored to default (empty)')
            eq(cfg.global.maintain.exempt_m.count, 0, 'maintain exempt list restored to empty')
            eq(cfg.maintain_exempt_m.count, 0, 'cfg.maintain_exempt_m empty by default')
        end
    end
end)
if not ok then failed = failed + 1; print('  FAIL config module: ' .. tostring(err)) end

-- ---------------------------------------------------------------------
-- region：地区匹配（用构造的归属地字符串，不依赖 IP 库）
-- ---------------------------------------------------------------------
section('region match')
local region = require('region')
do
    local parse, match = region.parse, region.match_area
    -- 解析 v3："国家|省份|城市|ISP|ISO"
    local p = parse('United States|California|Mountain View|Google LLC|US')
    eq(p.code, 'US', 'parse v3 code'); eq(p.country, 'United States', 'parse v3 country'); eq(p.city, 'Mountain View', 'parse v3 city')
    p = parse('中国|香港特别行政区|0|电讯盈科|CN')
    eq(p.code, 'CN', 'parse v3 HK code is CN'); eq(p.province, '香港特别行政区', 'parse v3 HK province')
    -- 解析 v2："国家|区域|省份|城市|ISP"，国外写作 "0|0|0|国家|0"
    p = parse('中国|0|广东省|深圳市|电信', 2)
    eq(p.province, '广东省', 'parse v2 province'); eq(p.city, '深圳市', 'parse v2 city'); eq(p.code, 'CN', 'parse v2 derives code')
    p = parse('0|0|0|美国|0', 2)
    eq(p.country, '美国', 'parse v2 foreign country'); eq(p.code, 'US', 'parse v2 foreign code'); eq(p.city, '', 'parse v2 city cleared')
    p = parse('0|0|0|United States|0', 2)
    eq(p.code, 'US', 'parse v2 english name code')
    eq(match('欧洲', parse('0|0|0|Germany|0', 2)), true, 'v2 continent by english name')
    eq(match('亚洲', parse('0|0|0|日本|0', 2)), true, 'v2 continent by chinese name')
    p = parse('0|0|0|内网IP|0', 2)
    eq(match('内网', p), true, 'v2 内网IP is lan'); eq(match('国外', p), false, 'v2 内网IP not abroad')
    p = parse('Reserved|Reserved|Reserved|0|0')
    eq(match('内网', p), true, 'Reserved is lan'); eq(match('国外', p), false, 'Reserved not abroad'); eq(match('亚洲', p), false, 'Reserved has no continent')

    local S = {
        mainland = parse('中国|浙江省|杭州市|阿里|CN'),
        hk = parse('中国|香港特别行政区|0|电讯盈科|CN'),
        mo = parse('中国|澳门特别行政区|0|澳门电讯|CN'),
        tw = parse('中国|台湾省|0|中华电信|CN'),
        us = parse('United States|California|Mountain View|Google LLC|US'),
        gb = parse('United Kingdom|England|London|0|GB'),
        de = parse('Germany|State of Berlin|Berlin|0|DE'),
        ro = parse('Romania|Timis County|0|0|RO'),
        jp = parse('Japan|Tokyo|Akiruno|0|JP'),
        tr = parse('Turkiye|Istanbul|Istanbul|0|TR'),
        ae = parse('United Arab Emirates|Dubai|Dubai|0|AE'),
        eg = parse('Egypt|Cairo|Cairo|0|EG'),
        br = parse('Brazil|Sao Paulo|Sao Paulo|0|BR'),
        au = parse('Australia|Queensland|Brisbane|0|AU'),
        za = parse('South Africa|Gauteng|Johannesburg|0|ZA'),
        aq = parse('Antarctica|0|0|0|AQ'),
    }
    local function hits(area, name) return match(area, S[name]) end
    -- 内置地区
    for _, name in ipairs({ 'mainland', 'hk', 'mo', 'tw' }) do
        eq(hits('国内', name), true, '国内 includes ' .. name)
        eq(hits('中国', name), true, '中国 includes ' .. name)
    end
    for _, name in ipairs({ 'hk', 'mo', 'tw' }) do
        eq(hits('中国大陆', name), false, '中国大陆 excludes ' .. name)
        eq(hits('大陆', name), false, '大陆 excludes ' .. name)
        eq(hits('内地', name), false, '内地 excludes ' .. name)
        eq(hits('国外', name), false, '国外 excludes ' .. name)
        eq(hits('港澳台', name), true, '港澳台 includes ' .. name)
    end
    eq(hits('中国大陆', 'mainland'), true, '中国大陆 includes mainland')
    eq(hits('大陆', 'mainland'), true, '大陆 includes mainland')
    eq(hits('内地', 'mainland'), true, '内地 includes mainland')
    eq(hits('中国内地', 'mainland'), true, '中国内地 includes mainland')
    eq(hits('港澳', 'hk'), true, '港澳 includes hk'); eq(hits('港澳', 'mo'), true, '港澳 includes mo')
    eq(hits('港澳', 'tw'), false, '港澳 excludes tw'); eq(hits('港澳', 'us'), false, '港澳 excludes us')
    eq(hits('香港', 'hk'), true, '香港 includes hk'); eq(hits('香港', 'tw'), false, '香港 excludes tw'); eq(hits('香港', 'mainland'), false, '香港 excludes mainland')
    eq(hits('澳门', 'mo'), true, '澳门 includes mo'); eq(hits('澳门', 'hk'), false, '澳门 excludes hk')
    eq(hits('台湾', 'tw'), true, '台湾 includes tw'); eq(hits('台湾', 'mainland'), false, '台湾 excludes mainland')
    eq(hits('港澳台', 'mainland'), false, '港澳台 excludes mainland')
    for _, name in ipairs({ 'us', 'gb', 'de', 'ro', 'jp', 'tr', 'ae', 'eg', 'br', 'au', 'za', 'aq' }) do
        eq(hits('国外', name), true, '国外 includes ' .. name)
        eq(hits('国内', name), false, '国内 excludes ' .. name)
    end
    eq(hits('国外', 'mainland'), false, '国外 excludes mainland')
    eq(hits('海外', 'us'), true, '海外 alias'); eq(hits('境外', 'us'), true, '境外 alias'); eq(hits('国外IP', 'us'), true, '国外IP alias')
    -- 把港澳台写成独立地区的旧数据（ISO 为 HK/MO/TW）
    eq(match('香港', parse('香港|0|0|0|HK')), true, 'old-style HK record'); eq(match('台湾', parse('Taiwan|0|0|0|TW')), true, 'old-style TW record')
    eq(match('港澳台', parse('Macao|0|0|0|MO')), true, 'old-style MO record'); eq(match('中国大陆', parse('香港|0|0|0|HK')), false, 'old-style HK excluded from mainland')
    -- 大洲
    eq(hits('欧洲', 'de'), true, '欧洲 de'); eq(hits('欧洲', 'ro'), true, '欧洲 ro'); eq(hits('欧洲', 'gb'), true, '欧洲 gb')
    eq(hits('欧洲', 'us'), false, '欧洲 excludes us'); eq(hits('欧洲', 'tr'), false, '欧洲 excludes tr')
    eq(hits('北美洲', 'us'), true, '北美洲 us'); eq(hits('北美洲', 'de'), false, '北美洲 excludes de')
    eq(hits('亚洲', 'jp'), true, '亚洲 jp'); eq(hits('亚洲', 'mainland'), true, '亚洲 mainland'); eq(hits('亚洲', 'hk'), true, '亚洲 hk'); eq(hits('亚洲', 'us'), false, '亚洲 excludes us')
    eq(hits('南美洲', 'br'), true, '南美洲 br'); eq(hits('大洋洲', 'au'), true, '大洋洲 au'); eq(hits('非洲', 'za'), true, '非洲 za'); eq(hits('南极洲', 'aq'), true, '南极洲 aq')
    eq(hits('非洲', 'us'), false, '非洲 excludes us')
    eq(hits('中东', 'tr'), true, '中东 tr'); eq(hits('中东', 'ae'), true, '中东 ae'); eq(hits('中东', 'eg'), true, '中东 eg')
    eq(hits('中东', 'jp'), false, '中东 excludes jp'); eq(hits('中东', 'de'), false, '中东 excludes de'); eq(hits('中东', 'mainland'), false, '中东 excludes mainland')
    -- 国家：写中文名或 ISO 代码（库中是英文名，按 ISO 匹配）
    eq(hits('美国', 'us'), true, '美国 us'); eq(hits('美国', 'gb'), false, '美国 excludes gb')
    eq(hits('英国', 'gb'), true, '英国 gb'); eq(hits('德国', 'de'), true, '德国 de'); eq(hits('罗马尼亚', 'ro'), true, '罗马尼亚 ro'); eq(hits('日本', 'jp'), true, '日本 jp')
    eq(hits('土耳其', 'tr'), true, '土耳其 tr (库中写作 Turkiye)'); eq(hits('阿联酋', 'ae'), true, '阿联酋 ae'); eq(hits('埃及', 'eg'), true, '埃及 eg')
    eq(hits('巴西', 'br'), true, '巴西 br'); eq(hits('南非', 'za'), true, '南非 za')
    eq(hits('us', 'us'), true, 'iso lowercase'); eq(hits('US', 'us'), true, 'iso uppercase'); eq(hits('CN', 'mainland'), true, 'iso CN'); eq(hits('CN', 'hk'), true, 'iso CN includes hk')
    eq(hits('United States', 'us'), true, 'english name'); eq(hits('United States', 'gb'), false, 'english name excludes gb'); eq(hits('usa', 'us'), true, 'english alias')
    -- 省份 / 城市：全称或前缀简称
    local gd, hainan, hnz = parse('中国|广东省|广州市|电信|CN'), parse('中国|海南省|海口市|电信|CN'), parse('中国|青海省|海南藏族自治州|0|CN')
    eq(match('广东', gd), true, 'province prefix'); eq(match('广东省', gd), true, 'province full'); eq(match('广东', S.mainland), false, 'province excludes other province')
    eq(match('海南', hainan), true, 'province short name'); eq(match('海南', hnz), false, 'province short name does not match same-name city')
    eq(match('杭州', S.mainland), true, 'city prefix'); eq(match('杭州市', S.mainland), true, 'city full'); eq(match('杭州', gd), false, 'city excludes other city')
    eq(match('内蒙古', parse('中国|内蒙古自治区|呼和浩特市|电信|CN')), true, 'inner mongolia prefix')
    eq(match('浙江', S.hk), false, 'province excludes hk')
    eq(#region.PROVINCES, 34, 'province list size')
    eq(match('不存在的地区', gd), false, 'unknown area'); eq(match('', gd), false, 'empty area'); eq(match(nil, gd), false, 'nil area')
    -- 自定义分组：按名称展开成员，成员不嵌套分组
    local groups = { ['欧美日'] = { '美国', '欧洲', '日本' }, ['套娃'] = { '欧美日' }, ['粤港'] = { '广东', '香港' }, ['欧盟成员'] = { '德国', '法国' } }
    eq(match('欧美日', S.us, groups), true, 'group member country'); eq(match('欧美日', S.de, groups), true, 'group member continent'); eq(match('欧美日', S.jp, groups), true, 'group member asia')
    eq(match('欧美日', S.br, groups), false, 'group excludes non-member'); eq(match('欧美日', S.mainland, groups), false, 'group excludes mainland')
    eq(match('套娃', S.us, groups), false, 'groups do not nest')
    eq(match('粤港', gd, groups), true, 'group with province'); eq(match('粤港', S.hk, groups), true, 'group with 香港')
    eq(match('欧盟成员', parse('France|Ile-de-France|Paris|0|FR'), groups), true, 'group member fr'); eq(match('欧盟成员', S.us, groups), false, 'group excludes us')
    -- 未定义的分组名不匹配任何地区
    eq(match('没有这个分组', S.us, groups), false, 'undefined group')
end

-- ---------------------------------------------------------------------
-- region：IP 库查找与地区限制（真实 xdb 存在时才做查找测试）
-- ---------------------------------------------------------------------
section('region')
do
    local xdb = WAF_BASE .. '/data/ip2region_v4.xdb'
    local f = io.open(xdb, 'rb')
    local has_xdb = f ~= nil
    if f then f:close() end
    local cfg = { global = {}, sites = { { name = 'a', region_explicit = true, region = { enabled = true, mode = 'deny', areas = { '国外' } } } } }
    eq(region.wanted(cfg), true, 'region.wanted true')
    eq(region.wanted({ global = {}, sites = {} }), false, 'region.wanted false')
    if not has_xdb then
        eq(region.enabled(cfg), false, 'enabled false without xdb')
        eq((region.check(cfg, '8.8.8.8', cfg.sites[1])), true, 'allow when xdb missing')
        print('    (skip lookup tests: ' .. xdb .. ' not present)')
    else
        eq(region.enabled(cfg), true, 'enabled with xdb')
        local r = region.lookup('114.114.114.114')
        eq(r:sub(1, 6), '中国', 'lookup 114.114.114.114: ' .. r)
        r = region.lookup('8.8.8.8')
        eq(r ~= '' and r:sub(1, 1) ~= '中', true, 'lookup 8.8.8.8 foreign: ' .. r)
        eq(region.lookup('192.168.1.1') ~= '', true, 'lookup private non-empty')
        eq(region.lookup(''), '', 'lookup empty')
        eq(region.lookup('999.1.1.1'), '', 'lookup invalid')
        eq(region.lookup('2001:db8::1'), '', 'lookup ipv6 empty')
        eq(region.lookup('223.5.5.5'):sub(1, 6), '中国', 'lookup 223.5.5.5: ' .. region.lookup('223.5.5.5'))
        -- deny 国外：8.8.8.8 拦截，223.5.5.5 放行，私网放行
        local site = cfg.sites[1]
        eq((region.check(cfg, '8.8.8.8', site)), false, 'deny 国外 blocks 8.8.8.8')
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny 国外 allows 223.5.5.5')
        eq((region.check(cfg, '192.168.1.1', site)), true, 'deny 国外 allows private')
        -- allow 中国：8.8.8.8 拦截，国内放行
        site.region = { enabled = true, mode = 'allow', areas = { '中国' } }
        eq((region.check(cfg, '8.8.8.8', site)), false, 'allow 中国 blocks 8.8.8.8')
        eq((region.check(cfg, '223.5.5.5', site)), true, 'allow 中国 allows 223.5.5.5')
        -- 省份前缀匹配（浙江 ≈ 浙江省；223.5.5.5 在杭州）
        site.region = { enabled = true, mode = 'deny', areas = { '浙江' } }
        eq((region.check(cfg, '223.5.5.5', site)), false, 'deny 浙江 blocks 223.5.5.5')
        site.region = { enabled = true, mode = 'deny', areas = { '广东' } }
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny 广东 allows 223.5.5.5')
        -- 国家中文名别名（v3 库中国外国家为英文名/ISO 代码）
        site.region = { enabled = true, mode = 'deny', areas = { '美国' } }
        eq((region.check(cfg, '8.8.8.8', site)), false, 'deny 美国 blocks 8.8.8.8')
        site.region = { enabled = true, mode = 'deny', areas = { '荷兰' } }
        eq((region.check(cfg, '8.8.8.8', site)), true, 'deny 荷兰 allows 8.8.8.8')
        -- 香港 / 台湾 属于"中国"（省份前缀匹配）
        site.region = { enabled = true, mode = 'deny', areas = { '香港' } }
        eq((region.check(cfg, '1.36.0.1', site)), false, 'deny 香港 blocks 1.36.0.1')
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny 香港 allows 223.5.5.5')
        -- 中国大陆（不含港澳台）与港澳
        site.region = { enabled = true, mode = 'allow', areas = { '中国大陆', '港澳' } }
        eq((region.check(cfg, '223.5.5.5', site)), true, 'allow 中国大陆+港澳 allows 223.5.5.5')
        eq((region.check(cfg, '1.36.0.1', site)), true, 'allow 中国大陆+港澳 allows HK 1.36.0.1')
        eq((region.check(cfg, '8.8.8.8', site)), false, 'allow 中国大陆+港澳 blocks 8.8.8.8')
        local _, raw, label = region.check(cfg, '8.8.8.8', site)
        eq(label, '', 'allow miss has empty label')
        eq(raw:find('United States', 1, true) ~= nil, true, 'allow miss returns raw region: ' .. tostring(raw))
        site.region = { enabled = true, mode = 'allow', areas = { '中国大陆' } }
        eq((region.check(cfg, '1.36.0.1', site)), false, 'allow 中国大陆 blocks HK')
        site.region = { enabled = true, mode = 'allow', areas = { '港澳台' } }
        eq((region.check(cfg, '1.36.0.1', site)), true, 'allow 港澳台 allows HK')
        eq((region.check(cfg, '223.5.5.5', site)), false, 'allow 港澳台 blocks mainland')
        -- 大洲
        site.region = { enabled = true, mode = 'deny', areas = { '北美洲' } }
        local allow, raw2, label2 = region.check(cfg, '8.8.8.8', site)
        eq(allow, false, 'deny 北美洲 blocks 8.8.8.8')
        eq(label2, '北美洲', 'deny hit label')
        eq(raw2:find('United States', 1, true) ~= nil, true, 'deny hit returns raw region: ' .. tostring(raw2))
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny 北美洲 allows 223.5.5.5')
        site.region = { enabled = true, mode = 'deny', areas = { '欧洲' } }
        eq((region.check(cfg, '80.94.95.40', site)), false, 'deny 欧洲 blocks 80.94.95.40 (Romania)')
        eq((region.check(cfg, '8.8.8.8', site)), true, 'deny 欧洲 allows 8.8.8.8')
        site.region = { enabled = true, mode = 'deny', areas = { '中东' } }
        eq((region.check(cfg, '8.8.8.8', site)), true, 'deny 中东 allows 8.8.8.8')
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny 中东 allows 223.5.5.5')
        -- 自定义分组（由 config.lua 从 region_groups.json 生成 cfg.groups）
        cfg.groups = { ['欧美'] = { '美国', '欧洲' } }
        site.region = { enabled = true, mode = 'deny', areas = { '欧美' } }
        eq((region.check(cfg, '8.8.8.8', site)), false, 'deny group 欧美 blocks 8.8.8.8')
        eq((region.check(cfg, '80.94.95.40', site)), false, 'deny group 欧美 blocks 80.94.95.40')
        local _, raw3, label3 = region.check(cfg, '80.94.95.40', site)
        eq(label3, '欧美', 'group hit label is the group name')
        eq(raw3:find('Romania', 1, true) ~= nil, true, 'group hit raw region')
        eq((region.check(cfg, '223.5.5.5', site)), true, 'deny group 欧美 allows 223.5.5.5')
        cfg.groups = nil
        eq((region.check(cfg, '8.8.8.8', site)), true, 'group gone after groups removed')
        -- 全局配置回退
        site.region = nil
        cfg.global = { region = { enabled = true, mode = 'deny', areas = { '国外' } } }
        eq((region.check(cfg, '8.8.8.8', site)), false, 'global region denies 8.8.8.8')
        site.region = { enabled = false }
        eq((region.check(cfg, '8.8.8.8', site)), true, 'site disabled overrides global')
        -- 未启用 / 无配置
        cfg.global = {}
        site.region = { enabled = false, mode = 'deny', areas = { '国外' } }
        eq((region.check(cfg, '8.8.8.8', site)), true, 'disabled region allows')
        site.region = nil
        eq((region.check(cfg, '8.8.8.8', site)), true, 'nil region allows')
        local st = region.stats()
        print('    xdb: ' .. st.size .. ' bytes, lookups ' .. st.lookups .. ', errors ' .. st.lookup_err)
    end
end

-- ---------------------------------------------------------------------
-- events（最近错误随心跳输出）
-- ---------------------------------------------------------------------
section('events')
do
    local events = require('events')
    local le = events.last_errors()
    eq(le.engine, '', 'events.last_errors empty initially')
    eq(le.flush, '', 'events.last_errors flush empty initially')
    events.report_error('unit', 'boom')
    le = events.last_errors()
    eq(le.engine:find('[unit] boom', 1, true) ~= nil, true, 'events.last_errors records engine error')
    eq(le.flush, '', 'events.last_errors flush untouched')
    events.set_last('flush', 'open /x', 'denied')
    eq(events.last_errors().flush:find('[open /x] denied', 1, true) ~= nil, true, 'events.last_errors records flush error')
    events.report_error('unit', string.rep('x', 1000))
    eq(#events.last_errors().engine < 260, true, 'events.last_errors truncated')
    -- 限速：同一键在窗口内只放行一次（线上曾因 add 失败返回 false 而不是 nil 导致限速完全失效）
    eq(events.rate_once('probe', 60), true, 'rate_once first call true')
    eq(events.rate_once('probe', 60), false, 'rate_once second call false')
    eq(events.rate_once('probe', 60), false, 'rate_once third call false')
    eq(events.rate_once('probe2', 60), true, 'rate_once other key true')
end

-- ---------------------------------------------------------------------
-- engine：地区限制与 CC 在观察 / 拦截模式下的处置（地区钩子用桩，不依赖 IP 库）
-- ---------------------------------------------------------------------
section('engine')
do
    local engine = require('engine')
    local action = require('action')
    local cc = require('cc')
    local events = require('events')
    ngx.header = {}
    local body = {}
    ngx.say = function(s) body[#body + 1] = s end
    local function reset(ip)
        for _, d in pairs(dicts) do d.data = {} end
        body = {}
        ngx.status = 200
        ngx.var = { host = 'Example.com', remote_addr = ip or '8.8.8.8', request_uri = '/', uri = '/', http_user_agent = 'curl/8.0' }
    end
    local function events_of()
        local out, E = {}, ngx.shared.waf_evt
        while true do
            local line = E:rpop('q')
            if not line then break end
            out[#out + 1] = json.decode(line)
        end
        return out
    end
    local empty = ip.build_matcher({})
    local function mk(over)
        local g = {
            enabled = true, mode = 'block', defense_level = 2, unknown_host = 'protect',
            block = { status = 403, type = 'html', html = '{HOST}|{IP}|{TYPE}|{RULE}', redirect_url = '' },
            bypass_hosts = {}, trusted_proxies = {},
            inspect = { args = true, cookies = true, body = true, max_body_size = 1048576 },
            methods = { enabled = false, allowed_set = {} },
            auto_ban = { enabled = true, threshold = 10, window = 60, ban_time = 600 },
            spider_bypass = { enabled = true },
            cc = { enabled = true, cycle = 10, threshold = 3, block_time = 300, mode = 'block', count_static = false },
            region = { enabled = true, mode = 'deny', areas = { '国外' } },
        }
        local cfg = {
            global = g, hosts = {}, secret = '', black_m = empty, white_m = empty, trusted_m = empty,
            url_wl = {}, categories = {}, custom_all = {}, static_ext = {}, bypass_hosts = {}, param_wl = {}, groups = {},
        }
        cfg.unknown_site = {
            name = '*', enabled = true, defense_level = 0, host_list = {}, cc = g.cc, auto_ban = g.auto_ban, rules = {},
            region = {}, region_explicit = false, white_m = empty, black_m = empty, url_wl = {}, param_wl = {}, custom = {},
        }
        for k, v in pairs(over or {}) do cfg[k] = v end
        return cfg
    end
    -- 地区钩子：8.8.8.8 命中"国外"
    engine.set_region(
        function(cfg) return cfg.region_on == true end,
        function(cfg, ip) if ip == '8.8.8.8' then return false, 'raw-region', '国外' end return true, '', '' end)

    -- 可信代理：X-Forwarded-For 从右往左跳过可信代理（最左边的值可被客户端伪造，不能直接采信）
    local tm = ip.build_matcher({ '10.0.0.1' })
    local tnow = os.time()
    eq(engine.pick_client_ip('1.2.3.4', tm, tnow), '1.2.3.4', 'xff single address')
    eq(engine.pick_client_ip('spoofed, 203.0.113.9', empty, tnow), '203.0.113.9', 'xff rightmost when no proxy trusted')
    eq(engine.pick_client_ip('1.2.3.4, 203.0.113.9, 10.0.0.1', tm, tnow), '203.0.113.9', 'xff skips trusted proxy, ignores spoofed left entry')
    eq(engine.pick_client_ip('1.2.3.4, 203.0.113.9, 10.0.0.1, 10.0.0.1', tm, tnow), '203.0.113.9', 'xff skips several trusted proxies')
    eq(engine.pick_client_ip('10.0.0.1, 10.0.0.1', tm, tnow), '10.0.0.1', 'xff all trusted -> leftmost')
    eq(engine.pick_client_ip('unknown, 203.0.113.9', tm, tnow), '203.0.113.9', 'xff invalid entries skipped')
    eq(engine.pick_client_ip('2001:db8::1, 203.0.113.9', tm, tnow), '203.0.113.9', 'xff ipv6 entry accepted')
    eq(engine.pick_client_ip('', tm, tnow), nil, 'xff empty')
    eq(engine.pick_client_ip(nil, tm, tnow), nil, 'xff missing')
    eq(engine.pick_client_ip('not-an-ip', tm, tnow), nil, 'xff only invalid entries')

    local cfg, res, ev
    -- 拦截模式：地区命中 → 默认阻断（静默断开 444，不返回任何内容）
    reset(); cfg = mk({ region_on = true })
    res = engine.evaluate(cfg)
    eq(action.is_exit(res), true, 'block mode: region hit exits')
    eq(res.code, 444, 'region default action drops silently')
    eq(ngx.status, 200, 'region drop leaves status untouched'); eq(#body, 0, 'region drop has no body')
    ev = events_of()
    eq(#ev, 1, 'block mode: one region event')
    eq(ev[1].cat, 'region', 'region event cat'); eq(ev[1].action, 'drop', 'region drop event action'); eq(ev[1].status, 444, 'region drop event status')
    eq(ev[1].rule, '国外', 'region event rule label')
    eq(ev[1].matched, 'raw-region', 'region event matched'); eq(ev[1].host, 'example.com', 'region event host'); eq(ev[1].site, '*', 'region event site')
    eq(events.stat_get('blocked'), 1, 'block mode: blocked stat'); eq(events.stat_get('cat:region'), 1, 'cat:region stat')
    -- 处置方式设为拒绝：返回阻断页（说明原因与地区）
    reset(); cfg = mk({ region_on = true }); cfg.global.actions = { region = 'reject' }
    res = engine.evaluate(cfg)
    eq(res.code, 200, 'region reject exits after page'); eq(ngx.status, 403, 'region reject status 403')
    eq(table.concat(body), 'example.com|8.8.8.8|地区访问限制：所在地区被限制访问|国外', 'region reject page shows reason and area')
    ev = events_of()
    eq(#ev, 1, 'region reject: one region event'); eq(ev[1].action, 'block', 'region reject event action'); eq(ev[1].status, 403, 'region reject event status')
    eq(events.stat_get('cat:region'), 1, 'cat:region stat')
    -- 观察模式：地区命中 → 只记录不拦截
    reset(); cfg = mk({ region_on = true }); cfg.global.mode = 'observe'
    eq(engine.evaluate(cfg), nil, 'observe mode: region hit allowed')
    eq(ngx.status, 200, 'observe mode: status untouched'); eq(#body, 0, 'observe mode: no response body')
    ev = events_of()
    eq(#ev, 1, 'observe mode: one region event')
    eq(ev[1].cat, 'region', 'observe region event cat'); eq(ev[1].action, 'observe', 'observe region event action'); eq(ev[1].rule, '国外', 'observe region event label')
    eq(ev[1].status, 0, 'observe region event status 0')
    eq(events.stat_get('observe'), 1, 'observe stat'); eq(events.stat_get('blocked'), 0, 'observe mode: blocked stat untouched')
    eq(engine.evaluate(cfg), nil, 'observe mode: second request allowed')
    eq(#events_of(), 0, 'observe region events rate limited per IP')
    reset('223.5.5.5'); cfg = mk({ region_on = true }); cfg.global.mode = 'observe'
    eq(engine.evaluate(cfg), nil, 'observe mode: other ip allowed'); eq(#events_of(), 0, 'observe mode: no event when region not hit')
    -- 白名单 IP 完全放行（即使命中地区）
    reset(); cfg = mk({ region_on = true }); cfg.white_m = ip.build_matcher({ { ip = '8.8.8.8' } })
    eq(engine.evaluate(cfg), nil, 'whitelisted ip allowed'); eq(#events_of(), 0, 'whitelisted ip produces no event')
    -- 拦截模式：CC 超限 → 封禁并拦截
    reset(); cfg = mk()
    for i = 1, 3 do eq(engine.evaluate(cfg), nil, 'block mode: cc request ' .. i .. ' allowed') end
    do -- 计数键存活时间 = 周期 + 1 秒：窗口结束即自然过期，不依赖仅 resty.core 提供的 shdict:expire
        local ttl
        for k, v in pairs(ngx.shared.waf_cc.data) do if k:sub(1, 3) == 'cc:' and k:sub(4, 4) ~= 't' then ttl = v.exp - os.time() end end
        local cycle = cfg.global.cc.cycle
        eq(ttl ~= nil and ttl >= cycle and ttl <= cycle + 1, true, 'cc counter key ttl = cycle + 1 (got ' .. tostring(ttl) .. ')')
    end
    eq(#events_of(), 0, 'block mode: no events under threshold')
    eq(action.is_exit(engine.evaluate(cfg)), true, 'block mode: cc over limit exits')
    eq(ngx.status, 403, 'block mode: cc status 403')
    eq(table.concat(body):find('CC攻击防护', 1, true) ~= nil, true, 'cc block page')
    local rec = cc.is_banned('8.8.8.8')
    eq(rec ~= nil and rec.r, 'cc', 'cc ban created')
    ev = events_of()
    eq(#ev, 1, 'block mode: one cc event'); eq(ev[1].cat, 'cc', 'cc event cat'); eq(ev[1].action, 'ban', 'cc event is a ban')
    eq(ev[1].ban_expire ~= nil, true, 'cc event has ban expire')
    eq(action.is_exit(engine.evaluate(cfg)), true, 'banned ip blocked on next request')
    ev = events_of()
    eq(#ev, 1, 'banned hit event'); eq(ev[1].cat, 'ban', 'banned hit event cat')
    -- 观察模式：CC 超限 → 只记录，不封禁
    reset(); cfg = mk(); cfg.global.mode = 'observe'
    for i = 1, 3 do eq(engine.evaluate(cfg), nil, 'observe mode: cc request ' .. i .. ' allowed') end
    eq(engine.evaluate(cfg), nil, 'observe mode: cc over limit allowed'); eq(#body, 0, 'observe mode: cc no response body')
    eq(cc.is_banned('8.8.8.8'), nil, 'observe mode: no cc ban')
    ev = events_of()
    eq(#ev, 1, 'observe mode: one cc event'); eq(ev[1].cat, 'cc', 'observe cc event cat'); eq(ev[1].action, 'observe', 'observe cc event action')
    eq(engine.evaluate(cfg), nil, 'observe mode: further cc requests allowed'); eq(#events_of(), 0, 'observe cc events rate limited per IP')
    eq(events.stat_get('bans'), 0, 'observe mode: bans stat untouched'); eq(events.stat_get('cat:cc'), 2, 'cat:cc stat counts every over-limit request')
    -- 观察模式 + JS 挑战：同样只记录
    reset(); cfg = mk(); cfg.global.mode = 'observe'; cfg.global.cc.mode = 'js'
    for i = 1, 4 do eq(engine.evaluate(cfg), nil, 'observe mode: js challenge not issued ' .. i) end
    eq(ngx.status, 200, 'observe mode: js challenge status untouched'); eq(#body, 0, 'observe mode: js challenge body empty')
    ev = events_of()
    eq(#ev, 1, 'observe mode: js mode event'); eq(ev[1].action, 'observe', 'observe mode: js mode event action')
    -- 观察模式：IP 黑名单仍然生效
    reset('9.9.9.9'); cfg = mk(); cfg.global.mode = 'observe'; cfg.black_m = ip.build_matcher({ { ip = '9.9.9.9', note = 'test' } })
    eq(action.is_exit(engine.evaluate(cfg)), true, 'observe mode: blacklist still blocks')
    ev = events_of()
    eq(#ev, 1, 'observe mode: blacklist event'); eq(ev[1].cat, 'ip_black', 'blacklist event cat'); eq(ev[1].action, 'block', 'blacklist event action')
    -- 观察模式：普通请求不产生任何记录
    reset(); cfg = mk(); cfg.global.mode = 'observe'
    eq(engine.evaluate(cfg), nil, 'observe mode: normal request allowed'); eq(#events_of(), 0, 'observe mode: normal request no event')
    -- 请求方法过滤：默认拒绝（页面），设为阻断时静默断开
    reset(); cfg = mk(); cfg.global.methods = { enabled = true, allowed_set = {} }
    res = engine.evaluate(cfg)
    eq(res.code, 200, 'method filter rejects with page'); eq(ngx.status, 403, 'method filter status 403')
    ev = events_of(); eq(ev[1].action, 'block', 'method reject event action'); eq(ev[1].status, 403, 'method reject event status')
    reset(); cfg = mk(); cfg.global.methods = { enabled = true, allowed_set = {} }; cfg.global.actions = { method = 'block' }
    res = engine.evaluate(cfg)
    eq(res.code, 444, 'method filter drops when set to block'); eq(#body, 0, 'method drop has no body')
    ev = events_of(); eq(ev[1].action, 'drop', 'method drop event action'); eq(ev[1].status, 444, 'method drop event status')
    -- IP 黑名单 / 封禁：默认拒绝；处置方式设为阻断时静默断开
    reset('9.9.9.9'); cfg = mk(); cfg.black_m = ip.build_matcher({ { ip = '9.9.9.9', note = 'test' } })
    res = engine.evaluate(cfg)
    eq(ngx.status, 403, 'blacklist default reject status'); eq(events_of()[1].action, 'block', 'blacklist default reject event')
    reset('9.9.9.9'); cfg = mk(); cfg.black_m = ip.build_matcher({ { ip = '9.9.9.9', note = 'test' } }); cfg.global.actions = { ban = 'block' }
    eq(engine.evaluate(cfg).code, 444, 'blacklist drops when ban action is block'); eq(events_of()[1].action, 'drop', 'blacklist drop event')
    reset(); cfg = mk(); cfg.global.actions = { ban = 'block' }
    for i = 1, 3 do eq(engine.evaluate(cfg), nil, 'ban-as-block: cc request ' .. i .. ' allowed') end
    res = engine.evaluate(cfg)
    eq(res.code, 200, 'cc over limit still returns page when cc action is reject'); eq(ngx.status, 403, 'cc over limit page status')
    ev = events_of(); eq(ev[1].action, 'ban', 'cc ban event'); eq(ev[1].status, 403, 'cc ban event status')
    eq(engine.evaluate(cfg).code, 444, 'banned ip dropped silently on next request')
    eq(events_of()[1].action, 'drop', 'banned hit drop event')
    -- CC 阻断优先于人机验证模式
    reset(); cfg = mk(); cfg.global.cc.mode = 'js'; cfg.global.actions = { cc = 'block' }
    for i = 1, 3 do eq(engine.evaluate(cfg), nil, 'cc silent with js mode: request ' .. i .. ' allowed') end
    eq(engine.evaluate(cfg).code, 444, 'cc action block wins over js challenge'); eq(#body, 0, 'cc silent issues no challenge page')
    -- 开放时间：全天关闭的计划（默认拒绝：503 提示页，不显示下次开放）
    local schedule = require('schedule')
    local closed_plan = schedule.build({ enabled = true, week = {} })
    local open_plan = schedule.build({ enabled = true, week = { string.rep('1', 24), string.rep('1', 24), string.rep('1', 24), string.rep('1', 24), string.rep('1', 24), string.rep('1', 24), string.rep('1', 24) } })
    reset(); cfg = mk(); cfg.unknown_site.plan = closed_plan
    res = engine.evaluate(cfg)
    eq(action.is_exit(res), true, 'schedule closed exits'); eq(ngx.status, 503, 'schedule closed status 503')
    eq(ngx.header['Retry-After'], nil, 'schedule closed without next open has no Retry-After')
    local page = table.concat(body)
    eq(page:find('<h1>系统暂未开放访问</h1>', 1, true) ~= nil, true, 'schedule page default title')
    eq(page:find('example.com', 1, true) ~= nil, true, 'schedule page shows host')
    eq(page:find('暂未安排', 1, true) ~= nil, true, 'schedule page shows no next open')
    eq(page:find('<script>', 1, true), nil, 'schedule page has no script')
    ev = events_of()
    eq(#ev, 1, 'schedule closed: one event'); eq(ev[1].cat, 'schedule', 'schedule event cat'); eq(ev[1].action, 'block', 'schedule reject event action')
    eq(ev[1].status, 503, 'schedule reject event status'); eq(ev[1].rule, closed_plan.hours_text, 'schedule event rule is hours text')
    eq(events.stat_get('cat:schedule'), 1, 'cat:schedule stat')
    eq(engine.evaluate(cfg) ~= nil, true, 'schedule closed: second request also refused')
    eq(#events_of(), 0, 'schedule events rate limited per IP')
    eq(cc.is_banned('8.8.8.8'), nil, 'schedule closed requests never reach CC')
    -- 阻断：静默断开
    reset(); cfg = mk(); cfg.unknown_site.plan = closed_plan; cfg.global.actions = { schedule = 'block' }
    res = engine.evaluate(cfg)
    eq(res.code, 444, 'schedule action block drops'); eq(#body, 0, 'schedule drop has no body')
    ev = events_of(); eq(ev[1].action, 'drop', 'schedule drop event action'); eq(ev[1].status, 444, 'schedule drop event status')
    -- 观察模式：只记录
    reset(); cfg = mk(); cfg.unknown_site.plan = closed_plan; cfg.global.mode = 'observe'
    eq(engine.evaluate(cfg), nil, 'observe mode: schedule closed allowed'); eq(#body, 0, 'observe mode: schedule no page')
    ev = events_of(); eq(#ev, 1, 'observe mode: schedule event'); eq(ev[1].action, 'observe', 'observe mode: schedule event action'); eq(ev[1].status, 0, 'observe mode: schedule event status 0')
    -- 例外 IP：只跳过开放时间检查（仍受 CC 等其它检查）
    reset(); cfg = mk(); cfg.unknown_site.plan = schedule.build({ enabled = true, week = {}, exempt = { { ip = '8.8.8.0/24', note = 'office' } } })
    eq(engine.evaluate(cfg), nil, 'exempt ip allowed when closed'); eq(#events_of(), 0, 'exempt ip produces no schedule event')
    for i = 1, 2 do eq(engine.evaluate(cfg), nil, 'exempt ip still counted by cc ' .. i) end
    eq(engine.evaluate(cfg) ~= nil, true, 'exempt ip still subject to cc limit'); eq(cc.is_banned('8.8.8.8').r, 'cc', 'exempt ip cc ban reason')
    reset(); cfg = mk(); cfg.unknown_site.plan = schedule.build({ enabled = true, week = {}, exempt = { { ip = '8.8.8.0/24', expire = os.time() - 10 } } })
    eq(engine.evaluate(cfg) ~= nil, true, 'expired exempt entry ignored')
    -- 计划关闭 / 全天开放 / 站点不限制：不产生任何记录
    reset(); cfg = mk(); cfg.unknown_site.plan = schedule.build({ enabled = false, week = {} })
    eq(engine.evaluate(cfg), nil, 'disabled plan allows'); eq(#events_of(), 0, 'disabled plan no event')
    reset(); cfg = mk(); cfg.unknown_site.plan = open_plan
    eq(engine.evaluate(cfg), nil, 'all-open plan allows'); eq(#events_of(), 0, 'all-open plan no event')
    -- 提示页：文案、联系方式、下次开放与 Retry-After（今天按自定义日期关闭，其余日子 00:00 起开放一小时）
    reset(); cfg = mk()
    cfg.unknown_site.plan = schedule.build({ enabled = true, tz_offset = 480, week = { '0', '1', '1', '1', '1', '1', '1' },
        notice = { title = 'OA 系统 <休息中>', subtitle = '', contact = '如需协助请联系信息部' },
        holidays = { closed = { os.date('!%Y-%m-%d', os.time() + 8 * 3600) } } })
    res = engine.evaluate(cfg)
    eq(ngx.status, 503, 'custom notice status'); eq(tonumber(ngx.header['Retry-After']) ~= nil, true, 'Retry-After present when next open exists')
    page = table.concat(body)
    eq(page:find('OA 系统 &lt;休息中&gt;', 1, true) ~= nil, true, 'notice title escaped')
    eq(page:find('<p class="contact">如需协助请联系信息部</p>', 1, true) ~= nil, true, 'notice contact shown')
    eq(page:find('当前不在系统开放时间内', 1, true) ~= nil, true, 'default subtitle kept')
    eq(page:find('<script>', 1, true), nil, 'notice page has no script')
    -- 自定义 HTML：占位符替换并转义
    reset(); cfg = mk()
    cfg.unknown_site.plan = schedule.build({ enabled = true, week = { '0', '1', '1', '1', '1', '1', '1' },
        notice = { html = '{HOST}|{TITLE}|{HOURS}|{NEXT}|<b>{CONTACT}</b>|{URI}', contact = 'a<b>' },
        holidays = { closed = { os.date('!%Y-%m-%d', os.time() + 8 * 3600) } } })
    engine.evaluate(cfg)
    page = table.concat(body)
    eq(page:find('example.com|系统暂未开放访问|', 1, true) ~= nil, true, 'custom html placeholders replaced')
    eq(page:find('<b>a&lt;b&gt;</b>', 1, true) ~= nil, true, 'custom html escapes contact')
    eq(page:sub(-1), '/', 'custom html ends with uri')
    eq(page:find('{HOST}', 1, true), nil, 'custom html leaves no placeholder')

    -- ------------------------------------------------------------------
    -- 运行模式：站点单独覆盖（block 拦截 / observe 观察 / maintain 停机维护），未设置时跟随全局
    -- ------------------------------------------------------------------
    -- 具名站点 Example.com（ngx.var.host），站点级字段通过 over 覆盖；mode_effective 按引擎加载时的算法算好
    local function site_cfg(over)
        local c = mk()
        local s = { name = 'Example.com', enabled = true, defense_level = 0, host_list = {}, cc = c.global.cc, auto_ban = c.global.auto_ban, rules = {},
            region = {}, region_explicit = false, white_m = empty, black_m = empty, url_wl = {}, param_wl = {}, custom = {} }
        for k, v in pairs(over or {}) do s[k] = v end
        if s.mode_effective == nil then s.mode_effective = (s.mode and s.mode ~= '' and s.mode) or c.global.mode end
        if s.maintain_until == nil then s.maintain_until = 0 end
        c.hosts['example.com'] = s
        c.sites = { s }
        return c, s
    end
    eq(action.type_name('maintain'), '停机维护', 'maintain type name')
    -- 全局观察 + 站点拦截：地区命中 → 拦截（站点模式优先于全局）
    reset(); cfg = site_cfg({ mode = 'block' }); cfg.global.mode = 'observe'; cfg.region_on = true
    eq(engine.evaluate(cfg).code, 444, 'site block mode overrides global observe: region hit dropped')
    ev = events_of(); eq(ev[1].action, 'drop', 'site block mode: region drop event')
    -- 全局拦截 + 站点观察：地区命中 → 只记录
    reset(); cfg = site_cfg({ mode = 'observe' }); cfg.region_on = true
    eq(engine.evaluate(cfg), nil, 'site observe mode overrides global block: region hit allowed')
    eq(#body, 0, 'site observe mode: no response body')
    ev = events_of(); eq(ev[1].action, 'observe', 'site observe mode: region observe event'); eq(ev[1].status, 0, 'site observe mode: event status 0')
    -- 未设置（跟随全局）：按全局处理
    reset(); cfg = site_cfg({ mode = '' }); cfg.region_on = true
    eq(engine.evaluate(cfg).code, 444, 'site without mode follows global block')
    -- 站点观察 + CC 超限：只记录，不封禁、不拦截
    reset(); cfg = site_cfg({ mode = 'observe' })
    for i = 1, 4 do eq(engine.evaluate(cfg), nil, 'site observe mode: cc request ' .. i .. ' allowed') end
    eq(cc.is_banned('8.8.8.8'), nil, 'site observe mode: no cc ban'); eq(events_of()[1].action, 'observe', 'site observe mode: cc observe event')
    -- 站点观察 + 黑名单：管理员明确指定的拒绝项仍然生效
    reset('9.9.9.9'); cfg = site_cfg({ mode = 'observe' }); cfg.black_m = ip.build_matcher({ { ip = '9.9.9.9', note = 'test' } })
    eq(action.is_exit(engine.evaluate(cfg)), true, 'site observe mode: blacklist still blocks')
    eq(events_of()[1].action, 'block', 'site observe mode: blacklist event action')
    -- 站点观察 + 开放时间：只记录
    reset(); cfg = site_cfg({ mode = 'observe', plan = schedule.build({ enabled = true, week = {} }) })
    eq(engine.evaluate(cfg), nil, 'site observe mode: schedule closed allowed'); eq(#body, 0, 'site observe mode: schedule no page')
    eq(events_of()[1].action, 'observe', 'site observe mode: schedule observe event')
    -- 停机维护：所有请求返回 503 维护页；全局为观察模式时同样生效；不写攻击日志，只计数
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.global.mode = 'observe'; cfg.region_on = true
    res = engine.evaluate(cfg)
    eq(action.is_exit(res), true, 'maintain: request refused'); eq(ngx.status, 503, 'maintain: status 503')
    eq(ngx.header['Retry-After'], '600', 'maintain: Retry-After defaults to 10 minutes')
    eq(ngx.header['Cache-Control'], 'no-store', 'maintain: no-store')
    page = table.concat(body)
    eq(page:find('<h1>系统停机维护中</h1>', 1, true) ~= nil, true, 'maintain: default title')
    eq(page:find('恢复时间待定', 1, true) ~= nil, true, 'maintain: no end time shows pending')
    eq(page:find('example.com', 1, true) ~= nil, true, 'maintain: page shows host')
    eq(page:find('8.8.8.8', 1, true) ~= nil, true, 'maintain: page shows client ip')
    eq(page:find('<script>', 1, true), nil, 'maintain: page has no script')
    eq(#events_of(), 0, 'maintain: no attack events'); eq(events.stat_get('maintain'), 1, 'maintain: stat counted')
    eq(events.stat_get('blocked'), 0, 'maintain: not counted as blocked'); eq(events.stat_get('observe'), 0, 'maintain: not counted as observe')
    eq(engine.evaluate(cfg) ~= nil, true, 'maintain: every request refused')
    eq(events.stat_get('maintain'), 2, 'maintain: stat counts every request'); eq(#events_of(), 0, 'maintain: still no events')
    eq(cc.is_banned('8.8.8.8'), nil, 'maintain: requests never reach CC')
    -- 自定义文案与联系方式（标题转义，说明留空用默认）
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.global.maintain = { notice = { title = '升级 <维护中>', subtitle = '', contact = '请联系 IT 部门' } }
    engine.evaluate(cfg); page = table.concat(body)
    eq(page:find('升级 &lt;维护中&gt;', 1, true) ~= nil, true, 'maintain: custom title escaped')
    eq(page:find('<p class="contact">请联系 IT 部门</p>', 1, true) ~= nil, true, 'maintain: contact shown')
    eq(page:find('系统正在停机维护', 1, true) ~= nil, true, 'maintain: default subtitle kept')
    -- 自定义 HTML：占位符替换
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.global.maintain = { notice = { html = '{HOST}|{TITLE}|{NEXT}|{CONTACT}|{IP}' } }
    engine.evaluate(cfg); eq(table.concat(body), 'example.com|系统停机维护中|恢复时间待定||8.8.8.8', 'maintain: custom html placeholders')
    -- 截止时间：页面显示预计恢复，Retry-After = 剩余秒数；到点后回落为全局模式
    reset(); cfg = site_cfg({ mode = 'maintain', maintain_until = os.time() + 3600 }); cfg.global.maintain = { notice = { html = '{NEXT}' } }
    engine.evaluate(cfg); page = table.concat(body)
    eq(page == '恢复时间待定', false, 'maintain with end time shows the time instead of pending')
    local ra = tonumber(ngx.header['Retry-After'])
    eq(ra ~= nil and ra > 3500 and ra <= 3600, true, 'maintain: Retry-After is remaining seconds (got ' .. tostring(ra) .. ')')
    reset(); cfg = site_cfg({ mode = 'maintain', maintain_until = os.time() - 10 }); cfg.global.mode = 'observe'; cfg.region_on = true
    eq(engine.evaluate(cfg), nil, 'maintain expired: falls back to global observe (allowed)')
    eq(ngx.status, 200, 'maintain expired: no maintenance page'); eq(#body, 0, 'maintain expired: no body')
    eq(events_of()[1].action, 'observe', 'maintain expired: observe event per global mode')
    reset(); cfg = site_cfg({ mode = 'maintain', maintain_until = os.time() - 10 }); cfg.global.mode = 'block'; cfg.region_on = true
    eq(engine.evaluate(cfg).code, 444, 'maintain expired with global block: region hit dropped')
    -- 放行：IP 白名单、全局维护放行 IP、证书验证目录；站点关闭（不防护）时整体跳过
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.white_m = ip.build_matcher({ { ip = '8.8.8.8' } })
    eq(engine.evaluate(cfg), nil, 'maintain: whitelisted ip passes'); eq(#body, 0, 'maintain: whitelisted ip gets no page')
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.maintain_exempt_m = ip.build_matcher({ { ip = '8.8.8.0/24', note = 'office' } })
    eq(engine.evaluate(cfg), nil, 'maintain: exempt ip passes'); eq(events.stat_get('maintain'), 0, 'maintain: exempt ip not counted')
    reset('9.9.9.9'); cfg = site_cfg({ mode = 'maintain' }); cfg.maintain_exempt_m = ip.build_matcher({ { ip = '8.8.8.0/24' } })
    engine.evaluate(cfg); eq(ngx.status, 503, 'maintain: ip outside exempt list still refused')
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.maintain_exempt_m = ip.build_matcher({ { ip = '8.8.8.0/24', expire = os.time() - 10 } })
    engine.evaluate(cfg); eq(ngx.status, 503, 'maintain: expired exempt entry no longer passes')
    reset(); cfg = site_cfg({ mode = 'maintain' }); ngx.var.request_uri = '/.well-known/acme-challenge/abc'; ngx.var.uri = '/.well-known/acme-challenge/abc'
    eq(engine.evaluate(cfg), nil, 'maintain: acme challenge path passes'); eq(#body, 0, 'maintain: acme path gets no page')
    reset(); cfg = site_cfg({ mode = 'maintain' }); ngx.var.request_uri = '/.well-known/acme-challengeX/abc'
    engine.evaluate(cfg); eq(ngx.status, 503, 'maintain: acme prefix only matches the challenge directory')
    reset(); cfg = site_cfg({ mode = 'maintain', enabled = false })
    eq(engine.evaluate(cfg), nil, 'disabled site bypasses the engine even with maintain mode'); eq(#body, 0, 'disabled site: no page')
    -- 模拟攻击的测试头只跳过白名单，不跳过维护页
    reset(); cfg = site_cfg({ mode = 'maintain' }); cfg.secret = 'tests3cr3t'; cfg.white_m = ip.build_matcher({ { ip = '8.8.8.8' } }); ngx.var.http_x_gmwaf_test = 'tests3cr3t'
    engine.evaluate(cfg); eq(ngx.status, 503, 'maintain: simulate header does not bypass the maintenance page')
    -- 维护页之前的封禁 / 黑名单对维护中的站点不再可见（维护页优先）
    reset('9.9.9.9'); cfg = site_cfg({ mode = 'maintain' }); cfg.black_m = ip.build_matcher({ { ip = '9.9.9.9' } })
    engine.evaluate(cfg); eq(ngx.status, 503, 'maintain: maintenance page wins over blacklist page')
    -- 未纳管域名（虚拟站点）没有 mode_effective 以外的字段也按全局处理
    reset(); cfg = mk(); cfg.unknown_site.mode_effective = 'maintain'; cfg.unknown_site.maintain_until = 0
    engine.evaluate(cfg); eq(ngx.status, 503, 'unknown site in maintain mode gets the page')
end

-- ---------------------------------------------------------------------
-- schedule：开放时间计划（日期换算、节假日日历、周网格、调休、例外 IP）
-- ---------------------------------------------------------------------
section('schedule')
do
    local schedule = require('schedule')
    eq(schedule.days_from_civil(1970, 1, 1), 0, 'days_from_civil epoch')
    eq(schedule.days_from_civil(2027, 1, 1), 20819, 'days_from_civil 2027-01-01')
    eq(schedule.date_str(0), '1970-01-01', 'date_str epoch'); eq(schedule.date_str(-1), '1969-12-31', 'date_str before epoch')
    eq(schedule.date_str(schedule.days_from_civil(2026, 12, 31)), '2026-12-31', 'date round trip')
    eq(schedule.wday_of(schedule.days_from_civil(2026, 12, 31)), 4, '2026-12-31 is thursday')
    eq(schedule.wday_of(schedule.days_from_civil(2026, 10, 1)), 4, '2026-10-01 is thursday')
    eq(schedule.wday_of(schedule.days_from_civil(2027, 1, 31)), 7, '2027-01-31 is sunday')
    eq(schedule.wday_of(schedule.days_from_civil(2027, 10, 1)), 5, '2027-10-01 is friday')
    eq(select(1, schedule.parse_date('2024-02-29')), 2024, 'parse_date leap day')
    eq(schedule.parse_date('2026-02-30'), nil, 'parse_date rejects impossible day')
    eq(schedule.parse_date('2027-1-5'), nil, 'parse_date rejects short form')
    eq(schedule.parse_date(20270101), nil, 'parse_date rejects number')
    -- 法定节假日日历（仓库内 rules/holidays.json，2026 / 2027 两年按国务院通知）
    local cal = schedule.load_calendar((arg[1] or '.') .. '/rules/holidays.json')
    eq(cal.closed['2027-02-05'], '春节', 'calendar holiday name'); eq(cal.closed['2027-02-13'], '春节', 'calendar holiday last day')
    eq(cal.closed['2027-02-14'], nil, 'makeup day is not a holiday'); eq(cal.work['2027-01-31'], true, 'calendar makeup day')
    eq(cal.work['2026-02-14'], true, 'calendar 2026 makeup day'); eq(cal.closed['2026-09-25'], '中秋节', 'calendar 2026 mid-autumn')
    eq(cal.closed['2026-12-31'], nil, 'calendar working day not holiday')
    eq(cal.years[2026], 33, 'calendar 2026 holiday day count'); eq(cal.years[2027], 29, 'calendar 2027 holiday day count')
    eq(cal.years[2028], nil, 'calendar 2028 not covered')
    local nocal = schedule.load_calendar('/nonexistent/holidays.json')
    eq(next(nocal.closed), nil, 'missing calendar file gives empty calendar')
    eq(next(schedule.load_calendar(nil).work), nil, 'nil path gives empty calendar')
    -- 北京时间 2027-01-01 00:00 = 1798761600
    local function ts(y, m, d, hh, mm) return schedule.days_from_civil(y, m, d) * 86400 + (hh or 0) * 3600 + (mm or 0) * 60 - 480 * 60 end
    eq(ts(2027, 1, 1), 1798732800, 'beijing midnight epoch'); eq(schedule.days_from_civil(2027, 1, 1) * 86400, 1798761600, 'utc midnight epoch')
    local ZERO = string.rep('0', 24)
    local OPEN = string.rep('0', 8) .. string.rep('1', 12) .. string.rep('0', 4)
    local plan = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN } }, cal)
    eq(plan.enabled, true, 'plan enabled'); eq(plan.tz, 480, 'plan default tz')
    eq(plan.week[6], ZERO, 'missing weekend rows padded as closed')
    eq(plan.common, OPEN, 'common hours of mon-fri')
    eq(plan.hours_text, '周一至周五 08:00-20:00；周六至周日 不开放（法定节假日不开放）', 'plan hours text')
    eq(schedule.is_open(plan, ts(2027, 1, 4, 9)), true, 'monday 09:00 open')
    eq(schedule.is_open(plan, ts(2027, 1, 4, 7)), false, 'monday 07:00 closed')
    eq(schedule.is_open(plan, ts(2027, 1, 4, 19, 59)), true, 'monday 19:59 open')
    eq(schedule.is_open(plan, ts(2027, 1, 4, 20)), false, 'monday 20:00 closed')
    eq(schedule.is_open(plan, ts(2027, 1, 9, 10)), false, 'saturday closed')
    eq(schedule.is_open(plan, ts(2027, 2, 8, 10)), false, 'spring festival monday closed')
    eq(schedule.is_open(plan, ts(2027, 1, 31, 10)), true, 'makeup sunday open with workday hours')
    eq(schedule.is_open(plan, ts(2027, 1, 31, 21)), false, 'makeup sunday closed outside workday hours')
    eq(schedule.is_open(plan, ts(2027, 1, 31, 7)), false, 'makeup sunday closed before workday hours')
    local _, row, ds, wday = schedule.day(plan, schedule.days_from_civil(2027, 1, 31))
    eq(row, OPEN, 'makeup day uses common row'); eq(ds, '2027-01-31', 'day date'); eq(wday, 7, 'day weekday')
    local kind = schedule.day(plan, schedule.days_from_civil(2027, 2, 8))
    eq(kind, 'holiday', 'holiday day kind'); kind = schedule.day(plan, schedule.days_from_civil(2027, 1, 4))
    eq(kind, 'normal', 'weekday day kind'); kind = schedule.day(plan, schedule.days_from_civil(2027, 1, 31))
    eq(kind, 'work', 'makeup day kind')
    -- 下次开放
    eq(schedule.next_open(plan, ts(2027, 1, 4, 7)), ts(2027, 1, 4, 8), 'next open same day')
    eq(schedule.next_open(plan, ts(2027, 1, 8, 20)), ts(2027, 1, 11, 8), 'next open after weekend')
    eq(schedule.next_open(plan, ts(2027, 2, 4, 20)), ts(2027, 2, 14, 8), 'next open is makeup day before next workday')
    eq(schedule.next_open(plan, ts(2027, 1, 31, 9)), ts(2027, 1, 31, 10), 'next open skips current hour when open now')
    eq(plan._next ~= nil, true, 'next open cached on plan')
    eq(schedule.fmt_next(plan, ts(2027, 1, 4, 8)), '2027-01-04（周一）08:00', 'fmt_next')
    eq(schedule.fmt(ts(2027, 1, 4, 8, 5), 480), '2027-01-04 08:05', 'fmt')
    eq(schedule.fmt(ts(2027, 1, 1), 0), '2026-12-31 16:00', 'fmt utc')
    eq(schedule.fmt_next(plan, nil), '', 'fmt_next nil')
    -- 调休：不跟随时补班日按周末处理
    local nofollow = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN }, holidays = { follow_makeup = false } }, cal)
    eq(schedule.is_open(nofollow, ts(2027, 1, 31, 10)), false, 'makeup sunday closed when not following makeup days')
    eq(schedule.is_open(nofollow, ts(2027, 2, 8, 10)), false, 'holidays still closed when not following makeup days')
    eq(schedule.next_open(nofollow, ts(2027, 2, 4, 20)), ts(2027, 2, 15, 8), 'next open skips makeup day when not following')
    -- 不启用节假日日历：一切按星期
    local nohol = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN }, holidays = { enabled = false } }, cal)
    eq(schedule.is_open(nohol, ts(2027, 2, 8, 10)), true, 'holiday open when calendar disabled')
    eq(schedule.is_open(nohol, ts(2027, 1, 31, 10)), false, 'makeup sunday stays closed when calendar disabled')
    eq(nohol.hours_text, '周一至周五 08:00-20:00；周六至周日 不开放', 'hours text without holiday note')
    -- 单日指定、自定义关闭 / 开放日期（优先级高于日历）
    local ov = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN }, holidays = { overrides = { ['2027-01-31'] = 'closed', ['2027-01-09'] = 'work', ['2027-01-10'] = 'x', ['bad'] = 'work' },
        closed = { '2027-01-04' }, open = { '2027-01-16' } } }, cal)
    eq(schedule.is_open(ov, ts(2027, 1, 31, 10)), false, 'override closed wins over makeup day')
    eq(schedule.is_open(ov, ts(2027, 1, 9, 10)), true, 'override work opens a saturday')
    eq(ov.overrides['2027-01-10'], nil, 'bad override value dropped'); eq(ov.overrides['bad'], nil, 'bad override date dropped')
    eq(schedule.is_open(ov, ts(2027, 1, 4, 9)), false, 'custom closed date closes a workday')
    eq(schedule.is_open(ov, ts(2027, 1, 16, 10)), true, 'custom open date opens a saturday')
    kind = schedule.day(ov, schedule.days_from_civil(2027, 1, 4)); eq(kind, 'closed', 'custom closed kind')
    kind = schedule.day(ov, schedule.days_from_civil(2027, 1, 16)); eq(kind, 'open', 'custom open kind')
    -- 自定义开放日期优先于法定节假日
    local openhol = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN }, holidays = { open = { '2027-02-08' } } }, cal)
    eq(schedule.is_open(openhol, ts(2027, 2, 8, 10)), true, 'custom open date overrides holiday')
    -- 工作日共同时段：周五只开上午时，补班日只开上午；周五仍按自己的行
    local AM = string.rep('0', 8) .. string.rep('1', 4) .. string.rep('0', 12)
    local common = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, AM } }, cal)
    eq(common.common, AM, 'common hours intersection')
    eq(schedule.is_open(common, ts(2027, 1, 31, 10)), true, 'makeup day within common hours')
    eq(schedule.is_open(common, ts(2027, 1, 31, 13)), false, 'makeup day outside common hours')
    eq(schedule.is_open(common, ts(2027, 1, 8, 10)), true, 'friday keeps its own hours'); eq(schedule.is_open(common, ts(2027, 1, 8, 13)), false, 'friday afternoon closed')
    local nocommon = schedule.build({ enabled = true, week = { ZERO, OPEN, OPEN, OPEN, OPEN } }, cal)
    eq(nocommon.common, ZERO, 'no common hours falls back to monday row')
    eq(schedule.is_open(nocommon, ts(2027, 1, 31, 10)), false, 'makeup day closed when monday closed')
    -- 全天关闭 / 多时段
    local closed = schedule.build({ enabled = true, week = {} }, cal)
    eq(closed.any_open, false, 'empty week has no open hour'); eq(schedule.is_open(closed, ts(2027, 1, 4, 9)), false, 'empty week closed')
    eq(schedule.next_open(closed, ts(2027, 1, 4, 9)), nil, 'no next open for empty week')
    eq(schedule.ranges('000000001111111100000000'), '08:00-16:00', 'ranges single')
    eq(schedule.ranges('000000001111000011110000'), '08:00-12:00、16:00-20:00', 'ranges multiple')
    eq(schedule.ranges(ZERO), '', 'ranges none'); eq(schedule.ranges(string.rep('1', 24)), '00:00-24:00', 'ranges full day')
    local TWO = '000000001111000011110000'
    local two = schedule.build({ enabled = true, week = { TWO, TWO, TWO, TWO, TWO, TWO, TWO } }, cal)
    eq(two.hours_text, '周一至周日 08:00-12:00、16:00-20:00（法定节假日不开放）', 'hours text multi window')
    eq(schedule.is_open(two, ts(2027, 1, 4, 13)), false, 'lunch break closed'); eq(schedule.is_open(two, ts(2027, 1, 4, 17)), true, 'afternoon window open')
    eq(schedule.next_open(two, ts(2027, 1, 4, 12)), ts(2027, 1, 4, 16), 'next open skips closed window')
    -- 规范化：非法字符、短行、非字符串行
    local w = schedule.normalize_week({ '0101', 'abc', 12 })
    eq(w[1], '0101' .. string.rep('0', 20), 'week row bad chars zeroed'); eq(w[2], ZERO, 'week row letters zeroed')
    eq(w[3], ZERO, 'week non-string row zeroed'); eq(#w, 7, 'week always 7 rows')
    -- 时区
    eq(schedule.build({ tz_offset = 9999 }).tz, 480, 'tz out of range reset'); eq(schedule.build({ tz_offset = 'abc' }).tz, 480, 'tz non-numeric reset')
    eq(schedule.build({ tz_offset = 0 }).tz, 0, 'tz zero kept'); eq(schedule.build({}).tz, 480, 'tz default')
    local utc = schedule.build({ enabled = true, week = { OPEN, OPEN, OPEN, OPEN, OPEN }, tz_offset = 0 }, cal)
    eq(schedule.is_open(utc, ts(2027, 1, 4, 1)), false, '01:00 beijing is 17:00 previous day in utc: closed')
    eq(schedule.is_open(utc, ts(2027, 1, 4, 16)), true, '16:00 beijing is 08:00 utc: open')
    eq(schedule.is_open(plan, ts(2027, 1, 4, 16)), true, '16:00 beijing open in beijing plan')
    eq(schedule.build(nil).enabled, false, 'nil raw builds disabled plan')
    -- 例外 IP
    local now = os.time()
    local ex = schedule.build({ enabled = true, week = {}, exempt = { { ip = '10.0.0.0/8', note = 'office' }, { ip = '1.2.3.4', expire = now - 10 }, 'bad-ip', '9.9.9.9' } })
    eq(#ex.exempt_m.bad, 1, 'exempt bad entry reported')
    eq(schedule.is_exempt(ex, ip.ipv4_to_num('10.1.2.3'), nil, now), true, 'exempt cidr')
    eq(schedule.is_exempt(ex, ip.ipv4_to_num('11.1.2.3'), nil, now), false, 'exempt other ip')
    eq(schedule.is_exempt(ex, ip.ipv4_to_num('1.2.3.4'), nil, now), false, 'exempt expired ignored')
    eq(schedule.is_exempt(ex, ip.ipv4_to_num('1.2.3.4'), nil, now - 100), true, 'exempt not yet expired')
    eq(schedule.is_exempt(ex, ip.ipv4_to_num('9.9.9.9'), nil, now), true, 'exempt string entry')
    eq(schedule.is_exempt(plan, ip.ipv4_to_num('10.1.2.3'), nil, now), false, 'no exempt list never exempts')
end

-- ---------------------------------------------------------------------
-- action：阻断页（模板变量转义）与品牌阻断页
-- ---------------------------------------------------------------------
section('action block page')
do
    local action = require('action')
    local cfg = { global = { block = { status = 403, type = 'html', html = '{HOST}|{IP}|{URI}|{RULE}', redirect_url = '' } } }
    local vars = { IP = '1.2.3.4', HOST = 'example.com', URI = '/?q=<script>alert(1)</script>&x="y"', TIME = '2026-12-31 10:00:00', TYPE = 'SQL注入', RULE = "it's", SITE = 's' }
    ngx.header = {}
    local page
    ngx.say = function(s) page = s end
    local function render(c, site)
        page, ngx.status, ngx.header = nil, 200, {}
        local r = action.block(c, site, vars)
        return r, ngx.status, page or ''
    end
    local _, st, html = render(cfg, nil)
    eq(st, 403, 'html block status'); eq(html, 'example.com|1.2.3.4|/?q=&lt;script&gt;alert(1)&lt;/script&gt;&amp;x=&quot;y&quot;|it&#39;s', 'block page escapes request values')
    eq(ngx.header.content_type, 'text/html; charset=utf-8', 'content type'); eq(ngx.header['Cache-Control'], 'no-store', 'cache control')
    -- 品牌阻断页（全局）
    cfg.global.block.type = 'brand'
    cfg.global.block.brand = { title = '访问受限 <b>测试</b>', subtitle = '请联系我们', contact = '邮箱 a@b.c', home = 'https://example.com/', color = '#AbC123', logo = 'data:image/png;base64,iVBORw0KGgo=' }
    _, st, html = render(cfg, nil)
    eq(st, 403, 'brand status')
    eq(html:find('<img class="logo" src="data:image/png;base64,iVBORw0KGgo=" alt="">', 1, true) ~= nil, true, 'brand logo img')
    eq(html:find('--c:#AbC123', 1, true) ~= nil, true, 'brand color')
    eq(html:find('<h1>访问受限 &lt;b&gt;测试&lt;/b&gt;</h1>', 1, true) ~= nil, true, 'brand title escaped')
    eq(html:find('<p class="sub">请联系我们</p>', 1, true) ~= nil, true, 'brand subtitle')
    eq(html:find('<a class="btn" href="https://example.com/">返回首页</a>', 1, true) ~= nil, true, 'brand home button')
    eq(html:find('<p>邮箱 a@b.c</p>', 1, true) ~= nil, true, 'brand contact')
    eq(html:find('<b>您的 IP</b>1.2.3.4', 1, true) ~= nil, true, 'brand page shows ip')
    eq(html:find('&lt;script&gt;', 1, true) ~= nil, true, 'brand page escapes uri')
    eq(html:find('<script>', 1, true), nil, 'brand page has no script tag')
    eq(html:find('感梦nginx防火墙', 1, true) ~= nil, true, 'brand page footer')
    eq(html:find('{HOST}', 1, true), nil, 'brand page no unreplaced vars')
    -- 不安全的值被丢弃，回退默认
    cfg.global.block.brand = { logo = 'javascript:alert(1)', home = '//evil.example.com/', color = 'red;background:url(x)', title = '', subtitle = '' }
    _, _, html = render(cfg, nil)
    eq(html:find('javascript:', 1, true), nil, 'unsafe logo dropped')
    eq(html:find('class="btn"', 1, true), nil, 'unsafe home dropped')
    eq(html:find('--c:#2f6fed', 1, true) ~= nil, true, 'default color')
    eq(html:find('<h1>访问受限</h1>', 1, true) ~= nil, true, 'default title')
    eq(html:find('class="logo" viewBox', 1, true) ~= nil, true, 'default logo svg')
    eq(html:find('由 感梦nginx防火墙 提供防护', 1, true) ~= nil, true, 'footer')
    eq(html:find('<p>邮箱', 1, true), nil, 'no contact block when empty')
    -- 站点覆盖：block_type=brand 时用站点品牌字段（非空字段覆盖全局），站点自定义 HTML 不参与
    cfg.global.block.type = 'html'
    cfg.global.block.brand = { title = '全局标题', color = '#000001' }
    local site = { name = 'a.test', block_type = 'brand', block_html = 'CUSTOM {IP}', brand = { title = 'A 站', logo = 'https://cdn.example.com/a.png', home = '/' } }
    _, _, html = render(cfg, site)
    eq(html:find('<h1>A 站</h1>', 1, true) ~= nil, true, 'site brand title overrides global')
    eq(html:find('src="https://cdn.example.com/a.png"', 1, true) ~= nil, true, 'site logo')
    eq(html:find('--c:#000001', 1, true) ~= nil, true, 'global color kept for site')
    eq(html:find('href="/"', 1, true) ~= nil, true, 'root home accepted')
    eq(html:find('CUSTOM', 1, true), nil, 'site custom html ignored for brand type')
    -- 跟随全局类型（html）时用站点自定义 HTML，品牌字段不生效
    site.block_type = ''
    _, _, html = render(cfg, site)
    eq(html, 'CUSTOM 1.2.3.4', 'site custom html used when following global html type')
    -- 站点覆盖为 close / redirect
    cfg.global.block.type = 'html'
    local r = render(cfg, { name = 'a.test', block_type = 'close' })
    eq(r.code, 444, 'site override close')
    cfg.global.block.redirect_url = 'https://example.com/blocked'
    r = render(cfg, { name = 'a.test', block_type = 'redirect' })
    eq(r.code, 302, 'site override redirect'); eq(ngx.header.location, 'https://example.com/blocked', 'redirect location')
    cfg.global.block.type = 'redirect'
    r = render(cfg, nil)
    eq(r.code, 302, 'global redirect'); eq(page, nil, 'redirect has no body')
    -- 非法全局类型回落为 html
    cfg.global.block.type = 'nope'; cfg.global.block.html = 'X'
    _, st, html = render(cfg, nil)
    eq(st, 403, 'unknown type status'); eq(html, 'X', 'unknown type renders html')
end

print(('\n%d passed, %d failed'):format(passed, failed))
os.exit(failed == 0 and 0 or 1)
