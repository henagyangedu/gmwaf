-- gmwaf :: engine.lua  检测主流水线（在 access 阶段执行）
--
-- 顺序：总开关 → 站点识别(按 host) → 客户端 IP → IP 白名单 → 停机维护 → 临时封禁 → 人机验证端点 → IP 黑名单
--       → 请求方法 → 地区限制 → 开放时间 → URL 白名单 → 敏感路径 → URI/参数/Cookie/请求体规则 → 扫描器 UA
--       → 自定义规则 → CC 防御（含人机验证）
--       1.8.0 起地区限制与开放时间在规则检测之前：不允许访问的流量没有再做规则检测的意义（也不必读请求体）。
--
-- 运行模式（每个请求按站点生效的模式处理）：全局 mode = observe | block；站点可用 mode 单独覆盖为
-- block 拦截 / observe 观察 / maintain 停机维护，未设置时跟随全局。
-- 观察模式：规则命中、地区限制、开放时间、CC 防御都只记录不拦截；IP 黑名单与请求方法过滤属于管理员明确指定的拒绝项，仍然生效。
-- 停机维护：除 IP 白名单、维护放行 IP 与证书验证目录外的所有请求都返回维护页（503）；它是管理员明确指定的动作，
--          全局处于观察模式时同样生效；不写攻击日志，只计数。
--
-- 处置方式（三层模型，global.actions 按项目配置）：
--   拒绝（reject）：请求被拒绝，返回说明页面（阻断页 / 品牌页 / 非开放时间提示页），事件 action = block
--   阻断（block）：静默断开连接（nginx 444），不返回任何内容，事件 action = drop
--   放行：全部检查通过。IP 白名单跳过全部检查；开放时间的例外 IP 只跳过开放时间检查。
--
-- 约定：本模块内任何拦截都通过 action 返回 EXIT 哨兵，并在 run() 末尾返回；
--       真正的 ngx.exit() 由 handle() 在 pcall 之外调用（ngx.exit 会抛出 Lua 错误，不能被 pcall 吞掉）。

local M = {}

local config = require('config')
local ip = require('ip')
local util = require('util')
local decoder = require('decoder')
local rules = require('rules')
local cc = require('cc')
local action = require('action')
local events = require('events')
local challenge = require('challenge')
local schedule = require('schedule')

local floor = math.floor
local s_lower, s_match, s_sub, s_gmatch = string.lower, string.match, string.sub, string.gmatch
local ngx_re_match = ngx.re.match
local ngx_re_find = ngx.re.find

local VERSION = '1.8.1'
M.VERSION = VERSION

-- 地区限制钩子（由 region 模块通过 set_region 替换；默认恒为允许）
local region_enabled = function(cfg) return false end
local region_check = function(cfg, ip_addr, site) return true, nil end

-- 搜索引擎蜘蛛 UA（仅用于跳过 CC 计数，不跳过规则）
local SPIDER_RE = [[\b(baiduspider|googlebot|bingbot|slurp|yisouspider|sosospider|sogou\s(web\s)?spider|360spider|haosouspider|bytespider|applebot|yandexbot|duckduckbot|msnbot|petalbot|spider|crawler|bot)\b]]
local DYN_CATS = { 'sqli', 'xss', 'rce', 'lfi' }

-- ---------------------------------------------------------------------
-- 辅助
-- ---------------------------------------------------------------------
-- 在字符串上匹配模式列表，返回命中的条目
local function match_patterns(list, s)
    if not s or s == '' then return nil end
    for i = 1, #list do
        if ngx_re_match(s, list[i].pat, 'ijo') then return list[i] end
    end
    return nil
end
M.match_patterns = match_patterns

local function is_spider(ua)
    if ua == '' then return false end
    return ngx_re_find(ua, SPIDER_RE, 'ijo') ~= nil
end

-- 在键值对列表中找出触发规则的参数名（仅在命中后调用）
local function find_param(pairs_list, pat)
    if not pairs_list then return '' end
    for i = 1, #pairs_list do
        local p = pairs_list[i]
        if ngx_re_match(p.k .. '=' .. p.v, pat, 'ijo') then return p.k end
    end
    return ''
end

-- ---------------------------------------------------------------------
-- 事件与拦截
-- ---------------------------------------------------------------------
local function push_event(ctx, site, kind, rule, matched, scope, param, act, expire, status)
    local ev = {
        t = util.now(), ip = ctx.ip, host = ctx.host, site = site.name or '*', m = ctx.method,
        uri = util.truncate(ctx.uri_raw, 600), cat = kind, rule = rule or '', desc = action.type_name(kind),
        matched = util.truncate(matched or '', 200), scope = scope or '', param = param or '',
        action = act or 'block', ua = util.truncate(ctx.ua, 300), status = status or 403,
    }
    if expire then ev.ban_expire = expire end
    return events.push(ev)
end

-- 输出阻断页；结果哨兵写入 ctx.exit_res
local function block_now(cfg, site, ctx, kind, rule_text, type_text, expire)
    ctx.exit_res = action.block(cfg, site, action.vars(ctx, site, kind, rule_text, type_text, expire))
end

-- 处置方式：'block' 阻断（静默断开） / 'reject' 拒绝（说明页面）。配置缺失或非法时用默认值
local ACTION_DEFAULTS = { rule = 'reject', method = 'reject', cc = 'reject', ban = 'reject', region = 'block', schedule = 'reject' }
local function action_of(g, key)
    local a = g.actions
    local v = type(a) == 'table' and a[key] or nil
    if v ~= 'block' and v ~= 'reject' then v = ACTION_DEFAULTS[key] end
    return v
end

local function drop_now(ctx)
    ctx.exit_res = action.drop()
end

local function rule_text_of(rule)
    if not rule then return '' end
    local t = rule.id or ''
    if rule.desc and rule.desc ~= '' then t = t .. ' ' .. rule.desc end
    return t
end

-- 站点在本请求中的运行模式：站点单独设置的优先，否则全局（单元测试里手工构造的站点没有 mode_effective）。
-- 停机维护设置了截止时间且已到点的，按全局模式处理（引擎配置在加载时算好的 mode_effective 不感知时间）
local function site_mode(cfg, site, now)
    local m = site and site.mode_effective
    if m == nil then m = cfg.global.mode end
    if m == 'maintain' then
        local until_ts = site.maintain_until or 0
        if until_ts ~= 0 and now >= until_ts then m = cfg.global.mode end
    end
    return m
end

-- 站点是否处于观察模式
local function observe_mode(cfg, site, now)
    return site_mode(cfg, site, now) == 'observe'
end

-- 规则命中后的处理：观察或拦截（含自动封禁）。返回 true 表示请求已被拦截
local function handle_hit(cfg, site, ctx, kind, rule, matched, scope, param)
    local observe = observe_mode(cfg, site, ctx.now) or (rule and rule.action == 'observe')
    local text = rule_text_of(rule)
    if observe then
        events.stat_incr('observe')
        events.stat_incr('cat:' .. kind)
        push_event(ctx, site, kind, text, matched, scope, param, 'observe', nil, 0)
        return false
    end
    events.stat_incr('blocked')
    events.stat_incr('cat:' .. kind)
    local silent = action_of(cfg.global, 'rule') == 'block'
    push_event(ctx, site, kind, text, matched, scope, param, silent and 'drop' or 'block', nil, silent and 444 or cfg.global.block.status)
    -- 恶意容忍度：窗口内命中次数达到阈值自动封禁（模拟攻击的测试请求不计入，避免把模拟器自己封掉）
    local ab = site.auto_ban
    if not ctx.force and ab.enabled and ab.threshold > 0 then
        local banned = cc.attack_hit(ctx.ip, site.name, ab.threshold, ab.window, ab.ban_time)
        if banned then
            events.stat_incr('bans')
            local rec = cc.is_banned(ctx.ip)
            local expire = rec and rec.e or (util.now() + ab.ban_time)
            push_event(ctx, site, 'auto', 'auto-ban ' .. ab.threshold .. '/' .. ab.window .. 's', ctx.ip, '', '', 'ban', expire, cfg.global.block.status)
        end
    end
    return true
end

-- 从 X-Forwarded-For 里取客户端 IP：从右往左跳过可信代理，取第一个不可信的地址（与 nginx real_ip_recursive 一致）。
-- 代理通常是追加式转发：客户端自带的值在左边，代理追加的真实地址在右边，所以最左边的值可以被客户端伪造
-- （伪造白名单 IP 即可绕过全部防护），不能直接采信。无效条目跳过；全是可信代理时取最左边的有效地址。
function M.pick_client_ip(xff, trusted_m, now)
    if type(xff) ~= 'string' or xff == '' then return nil end
    local addrs = {}
    for item in s_gmatch(xff, '[^,]+') do
        local a = s_match(item, '^%s*(.-)%s*$')
        if a and a ~= '' and ip.parse_entry(a) then addrs[#addrs + 1] = util.normalize_ip(a) end
    end
    if #addrs == 0 then return nil end
    for i = #addrs, 1, -1 do
        local a = addrs[i]
        local num = ip.ipv4_to_num(a)
        local bin = (not num) and ip.ip_to_bin(a) or nil
        if not (trusted_m and trusted_m.count > 0 and ip.match(trusted_m, num, bin, now)) then return a end
    end
    return addrs[1]
end

-- ---------------------------------------------------------------------
-- 主流程：返回 EXIT 哨兵（需要终止请求）或 nil（放行）
-- ---------------------------------------------------------------------
local function run(cfg)
    cfg = cfg or config.get()
    if not cfg then return nil end
    local g = cfg.global
    if not g.enabled then return nil end

    local ngx_var = ngx.var
    local host = s_lower(ngx_var.host or '')
    if host == '' then
        host = s_lower(ngx_var.http_host or '')
        host = s_match(host, '^([^:]+)') or host
    end
    if cfg.bypass_hosts[host] then return nil end

    local site = cfg.hosts[host]
    if not site then
        if g.unknown_host == 'bypass' then return nil end
        site = cfg.unknown_site
    end
    if site.enabled == false then return nil end

    events.stat_incr('requests')

    local method = ngx.req.get_method()
    local uri_raw = ngx_var.request_uri or ngx_var.uri or '/'
    if #uri_raw > 2048 then uri_raw = s_sub(uri_raw, 1, 2048) end
    local ctx = {
        host = host, method = method, ua = ngx_var.http_user_agent or '',
        uri_raw = uri_raw, exit_res = nil, force = false,
    }

    -- 客户端 IP（仅当来源为可信代理时采信 X-Forwarded-For；从右往左跳过可信代理，见 pick_client_ip）
    local ip_addr = util.normalize_ip(ngx_var.remote_addr) or '0.0.0.0'
    local ip_num = ip.ipv4_to_num(ip_addr)
    local ip_bin = nil
    if not ip_num then ip_bin = ip.ip_to_bin(ip_addr) end
    local now = ngx.now()
    if cfg.trusted_m.count > 0 and ip.match(cfg.trusted_m, ip_num, ip_bin, now) then
        local client = M.pick_client_ip(ngx_var.http_x_forwarded_for, cfg.trusted_m, now)
        if client then
            ip_addr = client
            ip_num = ip.ipv4_to_num(ip_addr)
            ip_bin = (not ip_num) and ip.ip_to_bin(ip_addr) or nil
        end
    end
    ctx.ip = ip_addr
    ctx.now = now

    -- IP 白名单：完全放行（携带测试密钥头的请求除外，供 gmwafd 模拟攻击）
    local force_check = cfg.secret ~= '' and ngx_var.http_x_gmwaf_test == cfg.secret
    ctx.force = force_check
    if not force_check and (ip.match(cfg.white_m, ip_num, ip_bin, now) or (site.white_m.count > 0 and ip.match(site.white_m, ip_num, ip_bin, now))) then
        events.stat_incr('whitelisted')
        return nil
    end

    -- 本请求的运行模式：观察（规则、地区、开放时间、CC 只记录）或停机维护
    local observe = observe_mode(cfg, site, now)

    -- 停机维护：白名单与全局「维护放行 IP」之外的请求一律返回维护页（503）；证书验证目录放行，避免维护期间证书续签失败。
    -- 截止时间到点后 site_mode 已回落为全局模式，不再进入本分支
    if site_mode(cfg, site, now) == 'maintain' then
        local until_ts = site.maintain_until or 0
        local em = cfg.maintain_exempt_m
        if not ((em and em.count > 0 and ip.match(em, ip_num, ip_bin, now)) or s_match(uri_raw, '^/%.well%-known/acme%-challenge/')) then
            events.stat_incr('maintain')
            ctx.exit_res = action.maintain_page(cfg, site, ctx, floor(now), until_ts)
            return ctx.exit_res
        end
    end

    -- 临时封禁（自动封禁 / CC 封禁 / 手动封禁）：默认拒绝并说明原因，可选阻断
    local ban = cc.is_banned(ip_addr)
    if ban then
        events.stat_incr('banned_hits')
        local silent = action_of(g, 'ban') == 'block'
        if events.rate_once('banhit:' .. ip_addr, 60) then
            push_event(ctx, site, 'ban', ban.r or 'ban', ip_addr, '', '', silent and 'drop' or 'block', ban.e, silent and 444 or g.block.status)
        end
        if silent then
            drop_now(ctx)
        else
            block_now(cfg, site, ctx, 'ban', ban.r or 'ban',
                ban.r == 'cc' and 'CC攻击防护：IP已被临时封禁' or (ban.r == 'auto' and '攻击次数过多：IP已被自动封禁' or 'IP已被临时封禁'), ban.e)
        end
        return ctx.exit_res
    end

    -- 人机验证端点（验证码图片 / 校验 / JS 挑战票据）
    local res = challenge.handle_endpoint(cfg, site, ctx)
    if res then return res end

    -- IP 黑名单：默认拒绝（页面显示备注 / 原因），可选阻断
    local hit = ip.match(cfg.black_m, ip_num, ip_bin, now)
    if not hit and site.black_m.count > 0 then hit = ip.match(site.black_m, ip_num, ip_bin, now) end
    if hit then
        events.stat_incr('blocked')
        events.stat_incr('cat:ip_black')
        local silent = action_of(g, 'ban') == 'block'
        if events.rate_once('bl:' .. ip_addr, 60) then
            push_event(ctx, site, 'ip_black', hit.raw or ip_addr, ip_addr, 'ip', (hit.item and hit.item.note) or '', silent and 'drop' or 'block', nil, silent and 444 or g.block.status)
        end
        if silent then drop_now(ctx) else block_now(cfg, site, ctx, 'ip_black', hit.raw or ip_addr, 'IP黑名单') end
        return ctx.exit_res
    end

    -- 请求方法过滤：默认拒绝，可选阻断
    local m_cfg = g.methods
    if m_cfg.enabled and not m_cfg.allowed_set[method] then
        events.stat_incr('blocked')
        events.stat_incr('cat:method')
        local silent = action_of(g, 'method') == 'block'
        push_event(ctx, site, 'method', method, method, 'method', '', silent and 'drop' or 'block', nil, silent and 444 or g.block.status)
        if silent then drop_now(ctx) else block_now(cfg, site, ctx, 'method', method, '不允许的请求方法') end
        return ctx.exit_res
    end

    -- 6) 地区限制（站点配置优先，否则沿用全局配置；需要 IP 归属地库，未加载时自动跳过）
    local region_cfg = (site.region_explicit and site.region) or g.region
    if type(region_cfg) == 'table' and region_cfg.enabled == true and region_enabled(cfg) then
        local allow, raw, label = region_check(cfg, ip_addr, site)
        if not allow then
            local whitelist = region_cfg.mode == 'allow'
            local rule_text = (label ~= nil and label ~= '') and label or (whitelist and '不在允许名单' or '地区限制')
            if observe then
                -- 观察模式：只记录，不拦截。计数每次都记，事件每个 IP 每分钟最多一条
                events.stat_incr('observe')
                events.stat_incr('cat:region')
                if events.rate_once('rg:' .. ip_addr, 60) then
                    push_event(ctx, site, 'region', rule_text, raw or '', 'ip', '', 'observe', nil, 0)
                end
            else
                events.stat_incr('blocked')
                events.stat_incr('cat:region')
                -- 默认阻断（静默断开，不给被限制地区任何提示），可设为拒绝（返回阻断页）
                local silent = action_of(g, 'region') == 'block'
                if events.rate_once('rg:' .. ip_addr, 60) then
                    push_event(ctx, site, 'region', rule_text, raw or '', 'ip', '', silent and 'drop' or 'block', nil, silent and 444 or g.block.status)
                end
                if silent then
                    drop_now(ctx)
                else
                    block_now(cfg, site, ctx, 'region', rule_text,
                        whitelist and '地区访问限制：所在地区不在允许名单' or '地区访问限制：所在地区被限制访问')
                end
                return ctx.exit_res
            end
        end
    end

    -- 6b) 开放时间（站点跟随全局计划或单独设置；例外 IP 只跳过本项检查，其余检查照常进行）
    local plan = site.plan
    if plan and plan.enabled and not schedule.is_open(plan, now) and not schedule.is_exempt(plan, ip_num, ip_bin, now) then
        if observe then
            -- 观察模式：只记录，不拦截。计数每次都记，事件每个 IP 每分钟最多一条
            events.stat_incr('observe')
            events.stat_incr('cat:schedule')
            if events.rate_once('sch:' .. ip_addr, 60) then
                push_event(ctx, site, 'schedule', plan.hours_text, schedule.fmt(now, plan.tz), 'time', '', 'observe', nil, 0)
            end
        else
            events.stat_incr('blocked')
            events.stat_incr('cat:schedule')
            if action_of(g, 'schedule') == 'block' then
                if events.rate_once('sch:' .. ip_addr, 60) then
                    push_event(ctx, site, 'schedule', plan.hours_text, schedule.fmt(now, plan.tz), 'time', '', 'drop', nil, 444)
                end
                drop_now(ctx)
            else
                if events.rate_once('sch:' .. ip_addr, 60) then
                    push_event(ctx, site, 'schedule', plan.hours_text, schedule.fmt(now, plan.tz), 'time', '', 'block', nil, 503)
                end
                ctx.exit_res = action.schedule_page(cfg, site, plan, ctx, floor(now))
            end
            return ctx.exit_res
        end
    end

    -- 路径解析
    local path_raw, query = s_match(uri_raw, '^(.-)%?(.*)$')
    if not path_raw then path_raw, query = uri_raw, '' end
    local path = decoder.normalize_path(path_raw)
    ctx.path = path
    -- 动态分类的 URL 草垛：规范化路径 + 保留空白的解码路径（规范化会去掉空白，"union select" 就成了 "unionselect"）
    local path_hay = path
    do
        local decoded = decoder.decode_path(path_raw)
        if decoded ~= path then path_hay = path .. '\n' .. decoded end
    end

    -- URL 白名单：跳过规则扫描（地区限制、开放时间、CC 照常）
    local whitelisted = false
    if #cfg.url_wl > 0 and (match_patterns(cfg.url_wl, path) or match_patterns(cfg.url_wl, uri_raw)) then whitelisted = true
    elseif #site.url_wl > 0 and (match_patterns(site.url_wl, path) or match_patterns(site.url_wl, uri_raw)) then whitelisted = true end

    local ext = util.get_ext(path)
    local is_static = cfg.static_ext[ext] == true
    local level = (site.defense_level and site.defense_level > 0) and site.defense_level or g.defense_level
    local cats = cfg.categories
    local site_rules = site.rules

    -- 单分类检测；返回 true 表示已拦截（ctx.exit_res 已置）
    local function check_cat(cat, scope, hay, pairs_list)
        if site_rules[cat] == false then return false end
        local rule, matched = rules.match(cats[cat], scope, hay, level)
        if not rule then return false end
        local param = pairs_list and find_param(pairs_list, rule.pat) or ''
        if handle_hit(cfg, site, ctx, cat, rule, matched, scope, param) then
            local text = rule_text_of(rule)
            if action_of(cfg.global, 'rule') == 'block' then drop_now(ctx)
            else block_now(cfg, site, ctx, cat, text, action.type_name(cat)) end
            return true
        end
        return false
    end

    local function check_custom(scope, hay, pairs_list)
        local cr, cm = rules.match_custom(site.custom, scope, hay)
        if not cr then return false end
        local param = pairs_list and find_param(pairs_list, cr.pat) or ''
        if handle_hit(cfg, site, ctx, 'custom', cr, cm, scope, param) then
            if action_of(cfg.global, 'rule') == 'block' then drop_now(ctx)
            else block_now(cfg, site, ctx, 'custom', cr.desc or cr.id, '自定义规则') end
            return true
        end
        return false
    end

    -- 查询参数：静态资源后缀的 URL 也检查（JSONP 等接口常以 .js 结尾）
    local function check_query()
        if query == '' or not g.inspect.args then return false end
        local hay, pl = decoder.parse_pairs(query, 512, site.param_wl)
        if hay == '' then return false end
        for i = 1, #DYN_CATS do
            if check_cat(DYN_CATS[i], 'args', hay, pl) then return true end
        end
        return check_custom('args', hay, pl)
    end

    -- 7) 规则检测（URL 白名单命中时跳过；拦截模式命中即结束，观察模式只记录）
    if not whitelisted then
        -- 1) 敏感文件/目录：对任何路径都检查
        if check_cat('sensitive', 'url', path) then return ctx.exit_res end

        if is_static then
            if check_query() then return ctx.exit_res end
        else
            -- 2) URI 动态分类
            for i = 1, #DYN_CATS do
                if check_cat(DYN_CATS[i], 'url', path_hay) then return ctx.exit_res end
            end

            -- 3) 查询参数
            if check_query() then return ctx.exit_res end

            -- 4) Cookie
            if g.inspect.cookies then
                local ck = ngx_var.http_cookie
                if type(ck) == 'string' and ck ~= '' then
                    local hay = decoder.parse_cookies(ck)
                    if hay ~= '' then
                        for i = 1, #DYN_CATS do
                            if check_cat(DYN_CATS[i], 'cookie', hay) then return ctx.exit_res end
                        end
                        if check_custom('cookie', hay) then return ctx.exit_res end
                    end
                end
            end

            -- 5) 请求体
            if g.inspect.body and method ~= 'GET' and method ~= 'HEAD' and g.inspect.max_body_size > 0 then
                local body = decoder.read_body(g.inspect.max_body_size, { multipart_scan = g.inspect.multipart_scan_size })
                if body.hay ~= '' then
                    if body.kind == 'multipart' and check_cat('upload', 'body', body.hay) then return ctx.exit_res end
                    for i = 1, #DYN_CATS do
                        if check_cat(DYN_CATS[i], 'body', body.hay) then return ctx.exit_res end
                    end
                    if check_custom('body', body.hay) then return ctx.exit_res end
                end
            end

            -- 6) 扫描器 / 恶意 UA（自定义规则也声明了 ua 位置的在这里检查）；其它分类里声明了 ua 位置的规则（如 Log4Shell）同样匹配 UA
            if ctx.ua ~= '' then
                if check_cat('scanner', 'ua', ctx.ua) or check_custom('ua', ctx.ua) then return ctx.exit_res end
                for i = 1, #DYN_CATS do
                    if check_cat(DYN_CATS[i], 'ua', ctx.ua) then return ctx.exit_res end
                end
            end

            -- 6b) 请求头：只匹配声明了 header 位置的规则（JNDI、OGNL 等常藏在自定义头里），Cookie 与 UA 各有独立位置
            if g.inspect.headers and cfg.header_rules then
                local hhay = decoder.header_hay(8192)
                if hhay ~= '' then
                    for i = 1, #DYN_CATS do
                        if check_cat(DYN_CATS[i], 'header', hhay) then return ctx.exit_res end
                    end
                end
            end
            if g.inspect.headers and site.custom and #site.custom > 0 then
                local hhay = decoder.header_hay(8192)
                if hhay ~= '' and check_custom('header', hhay) then return ctx.exit_res end
            end

            -- 7) 自定义规则（URL）
            if check_custom('url', path) then return ctx.exit_res end
        end
    end

    -- 8) CC 防御
    local c = site.cc
    if c.enabled and not (is_static and not c.count_static) and not (g.spider_bypass.enabled and is_spider(ctx.ua)) then
        local passed = (c.mode ~= 'block') and cc.has_pass(ip_addr)
        if not passed then
            local over = cc.cc_hit(ip_addr, site.name, c.cycle, c.threshold)
            if over then
            local rule_text = 'cc ' .. c.cycle .. 's/' .. c.threshold
            if observe then
                -- 观察模式：只计数记录，不封禁、不拦截、不下发人机验证（事件每个 IP 每分钟最多一条）
                events.stat_incr('observe')
                events.stat_incr('cat:cc')
                if events.rate_once('cco:' .. ip_addr, 60) then
                    push_event(ctx, site, 'cc', rule_text, tostring(c.threshold), 'cc', '', 'observe', nil, 0)
                end
            else
                -- 处置方式：默认按 CC 模式处理（人机验证 / 封禁并返回阻断页）；设为阻断时静默断开，不下发人机验证
                local silent = action_of(g, 'cc') == 'block'
                if not silent and (c.mode == 'js' or c.mode == 'captcha') then
                    return challenge.issue(cfg, site, ctx, c.mode)
                end
                local banned = cc.ban(ip_addr, 'cc', site.name, c.block_time)
                events.stat_incr('cat:cc')
                events.stat_incr('blocked')
                local expire = math.floor(ngx.now() + c.block_time + 0.5)
                if banned then
                    events.stat_incr('bans')
                    push_event(ctx, site, 'cc', rule_text, tostring(c.threshold), 'cc', '', 'ban', expire, silent and 444 or g.block.status)
                end
                if silent then
                    drop_now(ctx)
                else
                    block_now(cfg, site, ctx, 'cc', rule_text, 'CC攻击防护：请求过于频繁', expire)
                end
                return ctx.exit_res
            end
            end
        end
    end

    return nil
end

-- 由 region 模块替换钩子
function M.set_region(enabled_fn, check_fn)
    region_enabled = enabled_fn
    region_check = check_fn
end

-- 用给定配置跑一遍检测流程（单元测试用；返回值与 handle 的判定相同，不会调用 ngx.exit）
function M.evaluate(cfg)
    return run(cfg)
end

-- 入口：任何内部错误都放行（fail-open）并计数
function M.handle()
    local ok, res = pcall(run)
    if not ok then
        events.report_error('engine', res)
        return
    end
    if res ~= nil then
        return ngx.exit(res.code)
    end
end

return M
