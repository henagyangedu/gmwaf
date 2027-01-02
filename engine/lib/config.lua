-- gmwaf :: config.lua  配置加载（JSON 文件，按指纹热加载）
--
-- 配置文件（由 gmwafd 守护进程写入，Lua 只读）：
--   conf/global.json         全局设置
--   conf/sites.json          站点列表与站点级覆盖
--   conf/ip_blacklist.json   {"version":1,"items":[{"ip":"1.2.3.4","expire":0,"note":""}]}
--   conf/ip_whitelist.json   同上
--   conf/url_whitelist.json  {"version":1,"items":[{"pattern":"^/\\.well-known/","note":"ACME"}]}
--   conf/custom_rules.json   {"version":1,"rules":[{"id","name","scope","pattern","action","level","enabled","site"}]}
--   conf/rules-overlay.json  {"version":1,"categories":{"<分类>":{"disabled":[id],"edits":{id:{pattern,level,desc,scopes}},"extra":[规则]}}}  用户对内置规则的改动
--   conf/region_groups.json  {"version":1,"groups":[{"id","name","areas":[...]}]}  自定义地区分组（可选，缺省视为没有分组）
--   rules/<category>.json    内置规则集（见 rules.lua）
--   rules/holidays.json      法定节假日与调休上班日日历（见 schedule.lua；缺失时只按周网格判断）
-- 变更检测：conf/.version 内容（gmwafd 每次写入后更新）；若不存在则对所有文件做 md5 指纹。

local M = {}

local json = require('json')
local ip = require('ip')
local rules = require('rules')
local schedule = require('schedule')

local base = WAF_BASE or '/www/server/gmwaf'
M.base = base
-- GMWAF_CONF_DIR / GMWAF_RULES_DIR：仅供 deploy/precheck.sh 的独立临时实例使用（用默认配置验证引擎本身，
-- 不受线上用户配置影响；线上 nginx 不设置这两个变量）
M.conf_dir = os.getenv('GMWAF_CONF_DIR') or (base .. '/conf/')
M.rules_dir = os.getenv('GMWAF_RULES_DIR') or (base .. '/rules/')

local DEFAULT_CATEGORIES = { 'sensitive', 'sqli', 'xss', 'rce', 'lfi', 'scanner', 'upload' }
local CONFIG_FILES = { 'global.json', 'sites.json', 'ip_blacklist.json', 'ip_whitelist.json', 'url_whitelist.json', 'custom_rules.json' }
-- 可选配置文件：不存在不算错误（老版本升级后可能还没有这个文件）
local OPTIONAL_FILES = { 'region_groups.json', 'rules-overlay.json' }

local s_gsub, s_lower, s_match = string.gsub, string.lower, string.match
local t_concat, t_insert, t_sort = table.concat, table.insert, table.sort

-- ---------------------------------------------------------------------
-- 默认值
-- ---------------------------------------------------------------------
local DEFAULT_BLOCK_HTML = [[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>请求已被拦截</title>
<style>body{margin:0;background:#f3f5f8;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.box{max-width:640px;margin:12vh auto 0;background:#fff;border-radius:10px;box-shadow:0 4px 20px rgba(0,0,0,.06);padding:40px 48px}
.ico{width:56px;height:56px;border-radius:50%;background:#fef0f0;color:#f56c6c;font-size:30px;line-height:56px;text-align:center;margin:0 auto 18px}
h1{font-size:20px;text-align:center;margin:0 0 18px}p{line-height:1.8;margin:6px 0;color:#606266;font-size:14px}
.k{display:inline-block;min-width:64px;color:#909399}.foot{margin-top:24px;text-align:center;color:#c0c4cc;font-size:12px}</style></head>
<body><div class="box"><div class="ico">&#9888;</div><h1>请求已被网站防火墙拦截</h1>
<p><span class="k">您的 IP：</span>{IP}</p><p><span class="k">拦截原因：</span>{TYPE}</p><p><span class="k">命中规则：</span>{RULE}</p>
<p><span class="k">请求地址：</span>{URI}</p><p><span class="k">时间：</span>{TIME}</p>
<p style="margin-top:18px">如果这是误判，请联系网站管理员，并提供以上信息。</p></div><div class="foot">{HOST} &middot; 感梦nginx防火墙</div></body></html>]]

local G_DEFAULTS = {
    enabled = true, mode = 'block', defense_level = 2, unknown_host = 'protect',
    block = { status = 403, type = 'html', html = DEFAULT_BLOCK_HTML, redirect_url = '' },
    bypass_hosts = { '127.0.0.1', 'localhost', 'phpmyadmin' },
    trusted_proxies = {},
    inspect = { args = true, cookies = true, body = true, headers = true, max_body_size = 1048576, multipart_scan_size = 16777216,
        skip_static_ext = { 'css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'ico', 'svg', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'map', 'webp', 'bmp', 'mp4', 'mp3', 'm4v', 'm4a', 'avi', 'mov', 'flv', 'zip', 'gz', 'tgz', 'tar', 'rar', '7z', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'swf', 'apk', 'iso', 'img' } },
    methods = { enabled = false, allowed = { 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE', 'PATCH' } },
    auto_ban = { enabled = true, threshold = 10, window = 60, ban_time = 600 },
    spider_bypass = { enabled = true },
    cc = { enabled = true, cycle = 10, threshold = 120, block_time = 300, mode = 'block', count_static = false, pass_ttl = 1800 },
    param_whitelist = {},
    -- 处置方式（三层模型）：reject = 拒绝（返回说明页面），block = 阻断（静默断开连接，不返回任何内容）
    actions = { rule = 'reject', method = 'reject', cc = 'reject', ban = 'reject', region = 'block', schedule = 'reject' },
    -- 开放时间计划（结构见 schedule.lua）；默认关闭
    schedule = { enabled = false, tz_offset = 480 },
    -- 停机维护（站点运行模式 = maintain 时生效）：维护页文案与维护期间仍可访问的放行 IP
    maintain = { notice = { title = '', subtitle = '', contact = '', html = '' }, exempt = {} },
}

local S_DEFAULTS = {
    enabled = true, defense_level = 0, -- 0 表示跟随全局
    -- 运行模式：'' 跟随全局 | block 拦截模式 | observe 观察模式 | maintain 停机维护（本站单独设置）
    mode = '', maintain_until = 0, -- 停机维护截止时间（Unix 秒），0 = 一直维护到手动切换
    schedule_mode = 'global', -- global 跟随全局 / custom 本站单独设置 / off 不限制
    rules = { sensitive = true, sqli = true, xss = true, rce = true, lfi = true, scanner = true, upload = true },
    cc = {}, auto_ban = {}, region = { enabled = false, mode = 'deny', areas = {} },
    url_whitelist = {}, param_whitelist = {}, ip_whitelist = {}, ip_blacklist = {},
}

-- 品牌阻断页字段规范化：只保留字符串字段；不是表则返回 nil
local BRAND_KEYS = { 'logo', 'title', 'subtitle', 'contact', 'home', 'color' }
local function norm_brand(t)
    if type(t) ~= 'table' then return nil end
    local out = {}
    for _, k in ipairs(BRAND_KEYS) do
        if type(t[k]) == 'string' then out[k] = t[k] end
    end
    return out
end

-- 浅合并：返回新表，defaults 中缺失的键由 defaults 补齐（一层）
local function merge(defaults, t)
    local out = {}
    if type(defaults) == 'table' then for k, v in pairs(defaults) do out[k] = v end end
    if type(t) == 'table' then for k, v in pairs(t) do out[k] = v end end
    return out
end

local function read_file(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local body = f:read('*a')
    f:close()
    return body
end
M.read_file = read_file

local function to_set(arr)
    local s = {}
    if type(arr) == 'table' then for _, v in ipairs(arr) do if type(v) == 'string' then s[v] = true end end end
    return s
end

local function clamp_num(v, lo, hi, dflt)
    v = tonumber(v)
    if not v then return dflt end
    if v < lo then return lo end
    if v > hi then return hi end
    return v
end

-- ---------------------------------------------------------------------
-- 编译 URL 白名单
-- ---------------------------------------------------------------------
local function compile_patterns(list, errors, what)
    local out = {}
    if type(list) ~= 'table' then return out end
    for _, it in ipairs(list) do
        local pat = type(it) == 'table' and (it.pattern or it.pat or it.regex) or tostring(it)
        if pat and pat ~= '' then
            local err = rules.validate_pattern(pat)
            if err then
                errors[#errors + 1] = what .. ': invalid pattern "' .. pat .. '": ' .. err
            else
                out[#out + 1] = { pat = pat, note = it.note or '' }
            end
        end
    end
    return out
end

-- 地区列表规范化：去空白、去空项、去重，保持顺序
local function norm_areas(list)
    local out, seen = {}, {}
    if type(list) == 'table' then
        for _, a in ipairs(list) do
            if type(a) == 'string' then
                a = s_gsub(a, '^%s*(.-)%s*$', '%1')
                if a ~= '' and not seen[a] then
                    seen[a] = true
                    out[#out + 1] = a
                end
            end
        end
    end
    return out
end

-- ---------------------------------------------------------------------
-- 加载全部配置，构建派生结构
-- ---------------------------------------------------------------------
local function load_all()
    local t0 = ngx.now()
    local errors, invalid = {}, {}
    local raw = {}

    -- 1. 读取配置文件
    for _, name in ipairs(CONFIG_FILES) do
        local body = read_file(M.conf_dir .. name)
        if body then
            local doc, err = json.decode(body)
            if doc then raw[name] = doc else errors[#errors + 1] = name .. ': JSON 解析失败: ' .. tostring(err) end
        else
            errors[#errors + 1] = name .. ': 文件不存在'
        end
    end
    for _, name in ipairs(OPTIONAL_FILES) do
        local body = read_file(M.conf_dir .. name)
        if body and body ~= '' then
            local doc, err = json.decode(body)
            if doc then raw[name] = doc else errors[#errors + 1] = name .. ': JSON 解析失败: ' .. tostring(err) end
        end
    end

    -- 2. 全局
    local g_in = type(raw['global.json']) == 'table' and raw['global.json'] or {}
    local g = {}
    for k, v in pairs(G_DEFAULTS) do g[k] = v end
    for k, v in pairs(g_in) do
        if type(G_DEFAULTS[k]) == 'table' then
            if type(v) == 'table' then g[k] = merge(G_DEFAULTS[k], v)
            else errors[#errors + 1] = 'global.json: 字段 ' .. tostring(k) .. ' 类型错误，已使用默认值' end
        else
            g[k] = v
        end
    end
    g.defense_level = clamp_num(g.defense_level, 1, 3, 2)
    g.mode = (g.mode == 'observe') and 'observe' or 'block'
    g.unknown_host = (g.unknown_host == 'bypass') and 'bypass' or 'protect'
    g.block.status = clamp_num(g.block.status, 200, 599, 403)
    if g.block.type ~= 'html' and g.block.type ~= 'redirect' and g.block.type ~= 'close' and g.block.type ~= 'brand' then g.block.type = 'html' end
    g.block.brand = norm_brand(g.block.brand) or {}
    g.inspect.max_body_size = clamp_num(g.inspect.max_body_size, 0, 50 * 1024 * 1024, 1048576)
    -- 请求头检测（只匹配声明了 header 位置的规则，如 JNDI / OGNL）；大体积 multipart 只提取文件名时最多读取的字节数（0 = 只读前缀）
    g.inspect.headers = g.inspect.headers ~= false
    g.inspect.multipart_scan_size = clamp_num(g.inspect.multipart_scan_size, 0, 64 * 1024 * 1024, 16777216)
    g.auto_ban.threshold = clamp_num(g.auto_ban.threshold, 1, 100000, 10)
    g.auto_ban.window = clamp_num(g.auto_ban.window, 1, 86400, 60)
    g.auto_ban.ban_time = clamp_num(g.auto_ban.ban_time, 1, 86400 * 30, 600)
    g.cc.cycle = clamp_num(g.cc.cycle, 1, 3600, 10)
    g.cc.threshold = clamp_num(g.cc.threshold, 1, 10000000, 120)
    g.cc.block_time = clamp_num(g.cc.block_time, 1, 86400 * 7, 300)
    if g.cc.mode ~= 'js' and g.cc.mode ~= 'captcha' then g.cc.mode = 'block' end
    g.cc.pass_ttl = clamp_num(g.cc.pass_ttl, 60, 86400, 1800)
    g.cc.count_static = g.cc.count_static == true
    g.methods.allowed_set = to_set(g.methods.allowed)
    if type(g.region) == 'table' then g.region.areas = norm_areas(g.region.areas) end
    -- 处置方式：只接受 reject / block，其余回到默认值
    g.actions = type(g.actions) == 'table' and g.actions or {}
    for k, dflt in pairs(G_DEFAULTS.actions) do
        local v = g.actions[k]
        g.actions[k] = (v == 'reject' or v == 'block') and v or dflt
    end
    -- 开放时间：全局计划 + 法定节假日日历（rules/holidays.json，缺失时为空日历）
    local calendar = schedule.load_calendar(M.rules_dir .. 'holidays.json')
    g.plan = schedule.build(type(g_in.schedule) == 'table' and g_in.schedule or nil, calendar)
    if #g.plan.exempt_m.bad > 0 then
        errors[#errors + 1] = 'global.json: 开放时间的例外 IP 存在无法解析的条目'
    end
    -- 停机维护：维护页文案（缺省留空，渲染时用默认文案）与放行 IP。文案复制到新表，避免与默认值共用引用
    local mt_in = type(g.maintain) == 'table' and g.maintain or {}
    local nt_in = type(mt_in.notice) == 'table' and mt_in.notice or {}
    local notice = {}
    for _, k in ipairs({ 'title', 'subtitle', 'contact', 'html' }) do
        notice[k] = type(nt_in[k]) == 'string' and nt_in[k] or ''
    end
    local exempt = type(mt_in.exempt) == 'table' and mt_in.exempt or {}
    g.maintain = { notice = notice, exempt = exempt, exempt_m = ip.build_matcher(exempt) }
    if #g.maintain.exempt_m.bad > 0 then
        errors[#errors + 1] = 'global.json: 停机维护的放行 IP 存在无法解析的条目'
    end

    -- 3. 站点
    local s_in = raw['sites.json']
    local sites_list = (type(s_in) == 'table' and type(s_in.sites) == 'table') and s_in.sites or {}
    local hosts = {}
    local sites = {}
    for i, s in ipairs(sites_list) do
        if type(s) == 'table' and type(s.name) == 'string' and s.name ~= '' then
            local site = {}
            -- 默认值必须复制：下面的继承会直接写 site.cc / site.auto_ban，引用同一张默认表会让首次加载的值永远留着，
            -- 之后修改全局 CC / 自动封禁设置对站点不再生效（只有重载 nginx 才恢复）
            for k, v in pairs(S_DEFAULTS) do site[k] = type(v) == 'table' and merge(v, nil) or v end
            for k, v in pairs(s) do
                if type(S_DEFAULTS[k]) == 'table' and type(v) == 'table' then site[k] = merge(S_DEFAULTS[k], v) else site[k] = v end
            end
            site.name = s.name
            site.defense_level = clamp_num(site.defense_level, 0, 3, 0)
            -- 运行模式：只接受 block / observe / maintain，其余视为跟随全局；生效模式 = 本站设置，否则全局
            if site.mode ~= 'block' and site.mode ~= 'observe' and site.mode ~= 'maintain' then site.mode = '' end
            site.mode_effective = (site.mode ~= '' and site.mode) or g.mode
            site.maintain_until = tonumber(site.maintain_until) or 0
            if site.maintain_until < 0 then site.maintain_until = 0 end
            -- 站点级阻断页类型（空 = 跟随全局）与品牌阻断页字段
            if site.block_type ~= 'html' and site.block_type ~= 'redirect' and site.block_type ~= 'close' and site.block_type ~= 'brand' then site.block_type = '' end
            site.brand = norm_brand(site.brand)
            -- 站点是否显式配置了地区限制（未显式配置时沿用全局 region）
            site.region_explicit = (s.region ~= nil)
            site.region.areas = norm_areas(site.region.areas)
            -- 站点未显式配置的 CC / 自动封禁键继承全局默认
            for k, v in pairs(g.cc) do if site.cc[k] == nil then site.cc[k] = v end end
            for k, v in pairs(g.auto_ban) do if site.auto_ban[k] == nil then site.auto_ban[k] = v end end
            site.cc.cycle = clamp_num(site.cc.cycle, 1, 3600, 10)
            site.cc.threshold = clamp_num(site.cc.threshold, 1, 10000000, 120)
            site.cc.block_time = clamp_num(site.cc.block_time, 1, 86400 * 7, 300)
            if site.cc.mode ~= 'js' and site.cc.mode ~= 'captcha' then site.cc.mode = 'block' end
            site.auto_ban.threshold = clamp_num(site.auto_ban.threshold, 1, 100000, 10)
            site.auto_ban.window = clamp_num(site.auto_ban.window, 1, 86400, 60)
            site.auto_ban.ban_time = clamp_num(site.auto_ban.ban_time, 1, 86400 * 30, 600)
            -- 开放时间：global 跟随全局计划 / custom 本站单独设置 / off 不限制
            if site.schedule_mode ~= 'custom' and site.schedule_mode ~= 'off' then site.schedule_mode = 'global' end
            site.plan = nil
            if site.schedule_mode == 'custom' then
                site.plan = schedule.build(type(s.schedule) == 'table' and s.schedule or nil, calendar)
                if #site.plan.exempt_m.bad > 0 then
                    errors[#errors + 1] = 'sites.json: 站点 ' .. s.name .. ' 的开放时间例外 IP 存在无法解析的条目'
                end
            elseif g.plan.enabled then
                site.plan = g.plan
            end
            -- 主机名集合：name + hosts（别名）
            local hl = { s_lower(s.name) }
            if type(s.hosts) == 'table' then for _, h in ipairs(s.hosts) do if type(h) == 'string' and h ~= '' then hl[#hl + 1] = s_lower(s_gsub(h, '%s+', '')) end end end
            site.host_list = hl
            for _, h in ipairs(hl) do if not hosts[h] then hosts[h] = site end end
            site.white_m = ip.build_matcher(site.ip_whitelist)
            site.black_m = ip.build_matcher(site.ip_blacklist)
            if #site.white_m.bad > 0 or #site.black_m.bad > 0 then
                errors[#errors + 1] = 'sites.json: 站点 ' .. s.name .. ' 存在无法解析的 IP 条目'
            end
            site.url_wl = compile_patterns(site.url_whitelist, errors, 'sites.json[' .. s.name .. '].url_whitelist')
            site.param_wl = to_set(site.param_whitelist)
            site.custom = {}
            sites[#sites + 1] = site
        end
    end

    -- 4. 黑白名单
    local function items_of(name)
        local d = raw[name]
        if type(d) == 'table' and type(d.items) == 'table' then return d.items end
        return {}
    end
    local black_m = ip.build_matcher(items_of('ip_blacklist.json'))
    local white_m = ip.build_matcher(items_of('ip_whitelist.json'))
    local trusted_m = ip.build_matcher(type(g.trusted_proxies) == 'table' and g.trusted_proxies or {})

    -- 5. URL 白名单（全局）
    local gwl = compile_patterns(items_of('url_whitelist.json'), errors, 'url_whitelist.json')

    -- 6. 规则集
    local cat_names = DEFAULT_CATEGORIES
    local idx_body = read_file(M.rules_dir .. 'index.json')
    local idx = idx_body and json.decode(idx_body)
    if type(idx) == 'table' and type(idx.categories) == 'table' and #idx.categories > 0 then cat_names = idx.categories end
    local categories = {}
    for _, cat in ipairs(cat_names) do
        local body = read_file(M.rules_dir .. cat .. '.json')
        local doc
        if body then doc = json.decode(body) else errors[#errors + 1] = 'rules/' .. cat .. '.json: 文件不存在' end
        if not doc and body then errors[#errors + 1] = 'rules/' .. cat .. '.json: JSON 解析失败' end
        local c = rules.compile(doc, cat)
        if c.prefilter_err then errors[#errors + 1] = 'rules/' .. cat .. '.json: 预过滤正则无效: ' .. c.prefilter_err end
        for _, inv in ipairs(c.invalid) do invalid[#invalid + 1] = { id = inv.id, category = cat, err = inv.err, pattern = inv.pattern } end
        categories[cat] = c
    end
    -- 6b. 用户对内置规则的改动（控制台保存的覆盖层 conf/rules-overlay.json：停用 / 修改 / 新增），规则文件本身保持出厂内容、随版本更新
    local ov = raw['rules-overlay.json']
    local ov_cats = type(ov) == 'table' and type(ov.categories) == 'table' and ov.categories or {}
    for cat, c in pairs(categories) do
        local oc = ov_cats[cat]
        if type(oc) == 'table' then
            for _, inv in ipairs(rules.apply_overlay(c, oc)) do invalid[#invalid + 1] = { id = inv.id, category = cat, err = inv.err, pattern = inv.pattern } end
        end
    end

    -- 是否有声明了 header 位置的内置规则（没有就不必构造请求头 haystack）
    local header_rules = false
    for _, c in pairs(categories) do if c.scopes_present.header then header_rules = true end end

    -- 7. 自定义规则（按站点拆分：site = '*' 或站点名）
    local custom_all = {}
    local cr = raw['custom_rules.json']
    local crules = (type(cr) == 'table' and type(cr.rules) == 'table') and cr.rules or {}
    for i, r in ipairs(crules) do
        if type(r) == 'table' and type(r.pattern) == 'string' and r.pattern ~= '' then
            local scope = r.scope or 'url'
            local err = rules.validate_pattern(r.pattern)
            local entry = { id = r.id or ('custom-' .. i), name = r.name or '', scope = scope, pat = r.pattern, level = clamp_num(r.level, 1, 3, 1), action = (r.action == 'observe') and 'observe' or 'block', enabled = r.enabled ~= false, site = r.site or '*', category = 'custom', desc = r.name or '自定义规则' }
            if err then
                invalid[#invalid + 1] = { id = entry.id, category = 'custom', err = err, pattern = r.pattern }
            else
                custom_all[#custom_all + 1] = entry
                if entry.site ~= '*' then
                    local site = hosts[s_lower(entry.site)]
                    if site then site.custom[#site.custom + 1] = entry end
                end
            end
        end
    end
    -- 站点级列表补齐全局规则（site == '*'）
    for _, site in ipairs(sites) do
        for _, r in ipairs(custom_all) do if r.site == '*' then site.custom[#site.custom + 1] = r end end
    end

    -- 7b. 自定义地区分组：分组名 → 成员列表。引擎在内置地区与名称都未命中时按名称展开成员，
    --     成员里若写了另一个分组的名字不会被展开（分组不嵌套）
    local groups = {}
    local rg = raw['region_groups.json']
    local rg_list = (type(rg) == 'table' and type(rg.groups) == 'table') and rg.groups or {}
    for _, grp in ipairs(rg_list) do
        local name = (type(grp) == 'table' and type(grp.name) == 'string') and s_gsub(grp.name, '^%s*(.-)%s*$', '%1') or ''
        local areas = norm_areas(type(grp) == 'table' and grp.areas or nil)
        if name ~= '' and #areas > 0 then
            for i = #areas, 1, -1 do if areas[i] == name then table.remove(areas, i) end end
            groups[name] = areas
        end
    end

    -- 8. 其它派生
    -- 共享密钥：携带 X-GmWaf-Test: <secret> 的请求跳过 IP 白名单（供 gmwafd 模拟攻击使用）
    local secret = read_file(M.conf_dir .. 'secret') or ''
    secret = s_gsub(secret, '%s', '')
    local cfg = {
        global = g, sites = sites, hosts = hosts, unknown_site = nil, secret = secret,
        black_m = black_m, white_m = white_m, trusted_m = trusted_m,
        url_wl = gwl, categories = categories, cat_order = cat_names, custom_all = custom_all, groups = groups, header_rules = header_rules,
        maintain_exempt_m = g.maintain.exempt_m,
        static_ext = to_set(g.inspect.skip_static_ext), bypass_hosts = to_set(g.bypass_hosts),
        param_wl = to_set(g.param_whitelist), calendar = calendar,
        errors = errors, invalid = invalid,
        loaded_at = math.floor(ngx.now()), load_ms = math.floor((ngx.now() - t0) * 1000 + 0.5),
    }
    -- 未知 host 的"虚拟站点"：全部使用全局默认
    local u = {}
    for k, v in pairs(S_DEFAULTS) do u[k] = type(v) == 'table' and merge(v, nil) or v end
    u.name = '*'; u.enabled = true; u.defense_level = 0; u.host_list = {}
    u.cc = merge(g.cc, {}); u.auto_ban = merge(g.auto_ban, {})
    u.schedule_mode = 'global'; u.plan = g.plan.enabled and g.plan or nil
    u.mode = ''; u.mode_effective = g.mode; u.maintain_until = 0
    u.white_m = ip.build_matcher({}); u.black_m = ip.build_matcher({}); u.url_wl = {}; u.param_wl = {}; u.custom = custom_all
    cfg.unknown_site = u
    return cfg
end

-- ---------------------------------------------------------------------
-- 指纹
-- ---------------------------------------------------------------------
local function fingerprint()
    local v = read_file(M.conf_dir .. '.version')
    if v and #v > 0 then return s_gsub(v, '%s', '') end
    local parts = {}
    for _, name in ipairs(CONFIG_FILES) do parts[#parts + 1] = read_file(M.conf_dir .. name) or '' end
    for _, name in ipairs(OPTIONAL_FILES) do parts[#parts + 1] = read_file(M.conf_dir .. name) or '' end
    parts[#parts + 1] = read_file(M.conf_dir .. 'secret') or ''
    for _, cat in ipairs(DEFAULT_CATEGORIES) do parts[#parts + 1] = read_file(M.rules_dir .. cat .. '.json') or '' end
    return ngx.md5(t_concat(parts, '\1'))
end

-- ---------------------------------------------------------------------
-- 控制指令：gmwafd 写入 conf/commands.json 并更新 .version；各 worker 重载时读取，
-- 由第一个抢到 cmd:last 标记的 worker 执行（共享字典操作全局生效）。
-- ---------------------------------------------------------------------
local function process_commands()
    local body = read_file(M.conf_dir .. 'commands.json')
    if not body or body == '' then return end
    local cmd = json.decode(body)
    if type(cmd) ~= 'table' or cmd.id == nil then return end
    local D = ngx.shared.waf_cc
    if not D then return end
    if not D:add('cmd:last', tostring(cmd.id), 0) then return end
    local ok, cc = pcall(require, 'cc')
    if not ok then return end
    if cmd.unban_all then cc.unban_all() end
    if type(cmd.unban) == 'table' then
        for _, ip in ipairs(cmd.unban) do
            if type(ip) == 'string' and ip ~= '' then cc.unban(ip) end
        end
    end
    if type(cmd.clear_pass) == 'table' then
        for _, ip in ipairs(cmd.clear_pass) do
            if type(ip) == 'string' and ip ~= '' then cc.clear_pass(ip) end
        end
    end
end

-- ---------------------------------------------------------------------
-- 模块状态（每个 worker 独立）
-- ---------------------------------------------------------------------
local state = { cfg = nil, fp = nil, last_check = 0, load_error = nil, reloads = 0 }

local function do_load(reason)
    local ok, cfg = pcall(load_all)
    if ok and cfg then
        state.cfg = cfg
        state.load_error = nil
        state.reloads = state.reloads + 1
        local okfp, fp = pcall(fingerprint)
        if okfp then state.fp = fp end
        local okc, errc = pcall(process_commands)
        if not okc then ngx.log(ngx.ERR, '[gmwaf] process commands: ', tostring(errc)) end
        return cfg
    end
    state.load_error = tostring(cfg)
    return state.cfg
end

-- 获取当前配置（必要时加载）。返回 cfg 或 nil, err
function M.get()
    local now = ngx.now()
    if not state.cfg then
        local c = do_load('init')
        return c, state.load_error
    end
    if now - state.last_check < 1 then return state.cfg end
    state.last_check = now
    local ok, fp = pcall(fingerprint)
    if ok and fp and fp ~= state.fp then
        state.fp = fp
        return do_load('changed')
    end
    return state.cfg
end

function M.force_reload()
    state.fp = nil
    return do_load('forced')
end

function M.load_error() return state.load_error end
function M.reloads() return state.reloads end

-- 用 host 找站点配置
function M.find_site(cfg, host)
    if not host then return cfg.unknown_site end
    return cfg.hosts[host] or cfg.unknown_site
end

return M
