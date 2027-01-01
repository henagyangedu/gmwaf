-- gmwaf :: action.lua  处置输出（拒绝页 / 重定向 / 断连 / 非开放时间提示页 / JSON / 二进制）
--
-- 注意：ngx.exit()/ngx.redirect() 通过抛出 Lua 错误来终止请求，若被 pcall 捕获会导致"看似拦截、实则放行"。
-- 因此本模块只负责写状态码/响应头/响应体，并返回哨兵 EXIT(code)，由 engine.handle() 在 pcall 之外调用 ngx.exit。

local M = {}

local util = require('util')
local schedule = require('schedule')
local s_match = string.match
local floor = math.floor
local TYPE_NAMES = {
    sensitive = '敏感文件/目录访问', sqli = 'SQL注入', xss = 'XSS跨站脚本', rce = '命令/代码注入',
    lfi = '路径穿越/文件包含', scanner = '扫描器/恶意客户端', upload = '恶意文件上传',
    custom = '自定义规则', cc = 'CC攻击防护', ip_black = 'IP黑名单', method = '不允许的请求方法',
    region = '地区访问限制', ban = 'IP已被临时封禁', auto = '攻击次数过多，IP已自动封禁', manual = 'IP已被封禁',
    challenge = '人机验证', captcha = '人机验证', engine_error = '引擎内部错误', schedule = '非开放时间', maintain = '停机维护',
}
M.TYPE_NAMES = TYPE_NAMES

local EXIT_T = { __waf_exit = true }
local function EXIT(code)
    EXIT_T.code = code
    return EXIT_T
end
M.EXIT = EXIT
M.is_exit = function(v) return v == EXIT_T end

-- 根据规则分类/封禁原因得到中文说明
function M.type_name(kind)
    return TYPE_NAMES[kind] or kind or '安全防护'
end

-- 渲染阻断页模板变量。变量值一律 HTML 转义：URI / Host 来自请求本身，不转义会把攻击载荷原样回显到页面上（反射型 XSS）
local function render(tpl, vars)
    if type(tpl) ~= 'string' or tpl == '' then tpl = '' end
    local safe = {}
    for k, v in pairs(vars) do safe[k] = util.html_escape(tostring(v or '')) end
    return (tpl:gsub('{(%u+)}', function(k) return safe[k] or '' end))
end

-- ---------------------------------------------------------------------
-- 品牌阻断页（Pro）：站点自己的 Logo、标题、联系方式与主题色。
-- 字段来自配置文件，引擎只放行格式严格的值（Logo / 首页地址 / 颜色），其余按纯文本转义输出。
-- ---------------------------------------------------------------------
local BRAND_DEFAULTS = { title = '访问受限', subtitle = '您的请求触发了网站安全防护，如需帮助请联系网站管理员。', color = '#2f6fed' }
local BRAND_TPL = [[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{TITLE} - {HOST}</title>
<style>:root{--c:{COLOR}}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;background:linear-gradient(160deg,#f6f8fb 0%,#eef2f8 100%);font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.wrap{width:100%;max-width:560px;padding:40px 20px 24px}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:22px}
.logo{width:40px;height:40px;object-fit:contain;border-radius:8px}
.name{font-size:18px;font-weight:600;word-break:break-all}
.card{background:#fff;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.06);padding:36px 32px;text-align:center;border-top:4px solid var(--c)}
.mark{width:52px;height:52px;border-radius:50%;background:var(--c);color:#fff;margin:0 auto 16px;display:flex;align-items:center;justify-content:center}
.mark svg{width:26px;height:26px}
h1{font-size:22px;margin:0 0 10px;word-break:break-word}
.sub{color:#606266;font-size:14px;line-height:1.7;margin:0 0 22px;word-break:break-word}
.info{margin:0;padding:14px 18px;background:#f7f8fa;border-radius:10px;text-align:left;font-size:13px;line-height:1.9;color:#606266;word-break:break-all}
.info b{color:#909399;font-weight:400;display:inline-block;min-width:70px}
.btn{display:inline-block;margin-top:24px;padding:10px 26px;border-radius:8px;background:var(--c);color:#fff;text-decoration:none;font-size:14px}
.btn:hover{opacity:.9}
.foot{margin-top:22px;text-align:center;color:#909399;font-size:13px;line-height:1.8;word-break:break-word}
.foot small{display:block;color:#c0c4cc;font-size:12px}
</style></head><body><div class="wrap">
<div class="brand">]] .. '\1LOGO\2' .. [[<span class="name">{HOST}</span></div>
<div class="card"><div class="mark">]] .. '\1MARK\2' .. [[</div><h1>{TITLE}</h1><p class="sub">{SUBTITLE}</p>
<div class="info"><div><b>您的 IP</b>{IP}</div><div><b>拦截原因</b>{TYPE}</div><div><b>请求地址</b>{URI}</div><div><b>时间</b>{TIME}</div></div>
]] .. '\1HOME\2' .. [[</div>
<div class="foot">]] .. '\1CONTACT\2' .. [[<small>{HOST} · 由 感梦nginx防火墙 提供防护</small></div>
</div></body></html>]]

local function safe_logo(v)
    if type(v) ~= 'string' then return '' end
    v = util.trim(v)
    if #v > 400 * 1024 then return '' end
    if s_match(v, '^data:image/[%w.+-]+;base64,[%w+/=]+$') or s_match(v, '^https://[^%s"\'<>\\]+$') then return v end
    return ''
end

local function safe_home(v)
    if type(v) ~= 'string' then return '' end
    v = util.trim(v)
    if #v > 500 then return '' end
    if v == '/' or s_match(v, '^https?://[^%s"\'<>\\]+$') or s_match(v, '^/[^/%s"\'<>\\][^%s"\'<>\\]*$') then return v end
    return ''
end

local function brand_page(block, site, vars)
    local brand = {}
    if type(block.brand) == 'table' then for k, v in pairs(block.brand) do brand[k] = v end end
    -- 站点级品牌字段（非空的）覆盖全局
    if site and type(site.brand) == 'table' then
        for k, v in pairs(site.brand) do if type(v) == 'string' and v ~= '' then brand[k] = v end end
    end
    local text = function(k)
        local v = util.trim(type(brand[k]) == 'string' and brand[k] or '')
        if v == '' then v = BRAND_DEFAULTS[k] or '' end
        return (v:gsub('[%c]', ' '))
    end
    local color = BRAND_DEFAULTS.color
    if type(brand.color) == 'string' and s_match(brand.color, '^#%x%x%x%x%x%x$') then color = brand.color end
    local logo, home = safe_logo(brand.logo), safe_home(brand.home)
    local parts = {
        LOGO = logo ~= '' and ('<img class="logo" src="' .. logo .. '" alt="">')
            or ('<svg class="logo" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path d="M12 2 4 5v6c0 5.25 3.4 10.15 8 11 4.6-.85 8-5.75 8-11V5l-8-3z" fill="' .. color .. '"/><path d="M12 7v6" stroke="#fff" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="16.5" r="1" fill="#fff"/></svg>'),
        MARK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 7v6"/><circle cx="12" cy="16.5" r=".8" fill="currentColor"/></svg>',
        HOME = home ~= '' and ('<a class="btn" href="' .. home .. '">返回首页</a>') or '',
        CONTACT = text('contact') ~= '' and ('<p>' .. util.html_escape(text('contact')) .. '</p>') or '',
    }
    local v = {}
    for k, x in pairs(vars) do v[k] = x end
    v.TITLE, v.SUBTITLE, v.COLOR = text('title'), text('subtitle'), color
    local html = render(BRAND_TPL, v)
    -- 受信任的片段单独拼入（控制字符占位，不会与转义后的文本冲突）
    html = html:gsub('\1(%u+)\2', function(k) return parts[k] or '' end)
    return html
end

-- ---------------------------------------------------------------------
-- 阻断（三层模型）：静默断开连接。nginx 444 不返回任何响应，访客看不到页面与服务器信息
-- ---------------------------------------------------------------------
function M.drop()
    return EXIT(444)
end

-- 输出拦截响应（拒绝：返回说明页面）。vars: IP TYPE RULE URI TIME HOST EXPIRE SITE
function M.block(cfg, site, vars)
    local block = (cfg and cfg.global and cfg.global.block) or {}
    local btype = block.type or 'html'
    -- 站点可用 block_type 覆盖阻断页类型（空 = 跟随全局）
    if site and type(site.block_type) == 'string' and site.block_type ~= '' then btype = site.block_type end
    if btype == 'close' then return EXIT(444) end
    if btype == 'redirect' and type(block.redirect_url) == 'string' and block.redirect_url ~= '' then
        ngx.header.location = block.redirect_url
        return EXIT(ngx.HTTP_MOVED_TEMPORARILY)
    end
    local html
    if btype == 'brand' then
        html = brand_page(block, site, vars)
    else
        local tpl = block.html
        if site and type(site.block_html) == 'string' and site.block_html ~= '' then tpl = site.block_html end
        html = render(tpl, vars)
    end
    ngx.status = tonumber(block.status) or 403
    ngx.header.content_type = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.say(html)
    return EXIT(ngx.HTTP_OK)
end

-- ---------------------------------------------------------------------
-- 非开放时间提示页（503 + Retry-After）：说明开放时间、下次开放时间与当前时间；联系方式可留空。
-- 文案来自开放时间计划的 notice；自定义 HTML（Pro）与默认页使用同一组占位符。
-- ---------------------------------------------------------------------
local SCHEDULE_DEFAULTS = { title = '系统暂未开放访问', subtitle = '当前不在系统开放时间内，请在开放时间段内访问。' }
local SCHEDULE_TPL = [[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{TITLE} - {HOST}</title>
<style>*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(160deg,#f6f8fb 0%,#eef2f8 100%);font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.card{width:100%;max-width:520px;margin:24px 16px;background:#fff;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.06);padding:36px 32px;text-align:center;border-top:4px solid #2f6fed}
.clock{width:52px;height:52px;border-radius:50%;background:#2f6fed;margin:0 auto 16px;display:flex;align-items:center;justify-content:center}
.clock svg{width:26px;height:26px}
h1{font-size:22px;margin:0 0 10px;word-break:break-word}
.sub{color:#606266;font-size:14px;line-height:1.7;margin:0 0 22px;word-break:break-word}
.info{margin:0;padding:14px 18px;background:#f7f8fa;border-radius:10px;text-align:left;font-size:13px;line-height:1.9;color:#606266;word-break:break-all}
.info b{color:#909399;font-weight:400;display:inline-block;min-width:70px}
.contact{color:#606266;font-size:14px;line-height:1.7;margin:18px 0 0;word-break:break-word}
.foot{margin-top:22px;text-align:center;color:#909399;font-size:13px;word-break:break-word}
.foot small{display:block;color:#c0c4cc;font-size:12px}
</style></head><body><div class="card">
<div class="clock"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg></div>
<h1>{TITLE}</h1><p class="sub">{SUBTITLE}</p>
<div class="info"><div><b>开放时间</b>{HOURS}</div><div><b>下次开放</b>{NEXT}</div><div><b>当前时间</b>{TIME}</div><div><b>您的 IP</b>{IP}</div></div>
]] .. '\1CONTACT\2' .. [[
<div class="foot">{HOST}<small>由 感梦nginx防火墙 提供防护</small></div>
</div></body></html>]]

-- plan：schedule.build 的结果；now：当前 Unix 时间戳
function M.schedule_page(cfg, site, plan, ctx, now)
    local notice = plan.notice or {}
    local next_ts = schedule.next_open(plan, now)
    local contact = util.trim(notice.contact or '')
    local v = {
        IP = ctx.ip or '-', HOST = ctx.host or '', URI = util.truncate(ctx.uri_raw, 300),
        TIME = schedule.fmt(now, plan.tz), SITE = (site and site.name) or '',
        TITLE = (notice.title ~= '' and notice.title) or SCHEDULE_DEFAULTS.title,
        SUBTITLE = (notice.subtitle ~= '' and notice.subtitle) or SCHEDULE_DEFAULTS.subtitle,
        HOURS = plan.hours_text, CONTACT = contact,
        NEXT = schedule.fmt_next(plan, next_ts),
    }
    if v.NEXT == '' then v.NEXT = '暂未安排，请稍后再试' end
    local html
    if notice.html ~= '' then
        html = render(notice.html, v)
    else
        html = render(SCHEDULE_TPL, v)
        local part = contact ~= '' and ('<p class="contact">' .. util.html_escape(contact) .. '</p>') or ''
        html = html:gsub('\1(%u+)\2', function() return part end)
    end
    ngx.status = 503
    ngx.header.content_type = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    if next_ts then
        local wait = next_ts - floor(now)
        if wait < 1 then wait = 1 elseif wait > 31536000 then wait = 31536000 end
        ngx.header['Retry-After'] = tostring(wait)
    end
    ngx.say(html)
    return EXIT(ngx.HTTP_OK)
end

-- ---------------------------------------------------------------------
-- 停机维护页（503 + Retry-After）：站点运行模式为「停机维护」时返回给除放行 IP 外的所有访客。
-- 文案来自 global.maintain.notice；自定义 HTML（Pro）与默认页使用同一组占位符：
-- {TITLE} {SUBTITLE} {CONTACT} {HOST} {IP} {URI} {TIME} {NEXT}（预计恢复时间，未设置截止时间时为"恢复时间待定"）
-- ---------------------------------------------------------------------
local MAINTAIN_DEFAULTS = { title = '系统停机维护中', subtitle = '系统正在停机维护，暂时无法访问，请稍后再试。' }
local MAINTAIN_TPL = [[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{TITLE} - {HOST}</title>
<style>*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(160deg,#f6f8fb 0%,#eef2f8 100%);font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.card{width:100%;max-width:520px;margin:24px 16px;background:#fff;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.06);padding:36px 32px;text-align:center;border-top:4px solid #e6a23c}
.gear{width:52px;height:52px;border-radius:50%;background:#e6a23c;margin:0 auto 16px;display:flex;align-items:center;justify-content:center}
.gear svg{width:26px;height:26px}
h1{font-size:22px;margin:0 0 10px;word-break:break-word}
.sub{color:#606266;font-size:14px;line-height:1.7;margin:0 0 22px;word-break:break-word}
.info{margin:0;padding:14px 18px;background:#f7f8fa;border-radius:10px;text-align:left;font-size:13px;line-height:1.9;color:#606266;word-break:break-all}
.info b{color:#909399;font-weight:400;display:inline-block;min-width:70px}
.contact{color:#606266;font-size:14px;line-height:1.7;margin:18px 0 0;word-break:break-word}
.foot{margin-top:22px;text-align:center;color:#909399;font-size:13px;word-break:break-word}
.foot small{display:block;color:#c0c4cc;font-size:12px}
</style></head><body><div class="card">
<div class="gear"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg></div>
<h1>{TITLE}</h1><p class="sub">{SUBTITLE}</p>
<div class="info"><div><b>预计恢复</b>{NEXT}</div><div><b>当前时间</b>{TIME}</div><div><b>您的 IP</b>{IP}</div></div>
]] .. '\1CONTACT\2' .. [[
<div class="foot">{HOST}<small>由 感梦nginx防火墙 提供防护</small></div>
</div></body></html>]]

-- cfg / site：引擎配置与站点；until_ts：维护截止时间（Unix 秒），0 = 未设置；now：当前 Unix 时间戳
function M.maintain_page(cfg, site, ctx, now, until_ts)
    local g = (cfg and cfg.global) or {}
    local mt = type(g.maintain) == 'table' and g.maintain or {}
    local notice = type(mt.notice) == 'table' and mt.notice or {}
    local tz = (type(g.plan) == 'table' and g.plan.tz) or 480
    local contact = util.trim(notice.contact or '')
    local next_text = '恢复时间待定'
    if until_ts and until_ts > 0 then next_text = schedule.fmt(until_ts, tz) end
    local v = {
        IP = ctx.ip or '-', HOST = ctx.host or '', URI = util.truncate(ctx.uri_raw, 300),
        TIME = schedule.fmt(now, tz), SITE = (site and site.name) or '',
        TITLE = (notice.title ~= nil and notice.title ~= '') and notice.title or MAINTAIN_DEFAULTS.title,
        SUBTITLE = (notice.subtitle ~= nil and notice.subtitle ~= '') and notice.subtitle or MAINTAIN_DEFAULTS.subtitle,
        CONTACT = contact, NEXT = next_text,
    }
    local html
    if notice.html ~= nil and notice.html ~= '' then
        html = render(notice.html, v)
    else
        html = render(MAINTAIN_TPL, v)
        local part = contact ~= '' and ('<p class="contact">' .. util.html_escape(contact) .. '</p>') or ''
        html = html:gsub('\1(%u+)\2', function() return part end)
    end
    ngx.status = 503
    ngx.header.content_type = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    -- Retry-After：有截止时间按剩余秒数；没有时给 10 分钟，让搜索引擎稍后重试而不是当作永久失效
    local wait = 600
    if until_ts and until_ts > 0 then
        wait = until_ts - now
        if wait < 1 then wait = 1 elseif wait > 31536000 then wait = 31536000 end
    end
    ngx.header['Retry-After'] = tostring(wait)
    ngx.say(html)
    return EXIT(ngx.HTTP_OK)
end

-- 输出 JSON（内部接口用）
function M.json(tbl, status)
    local json = require('json')
    ngx.status = status or 200
    ngx.header.content_type = 'application/json; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.say(json.encode(tbl))
    return EXIT(ngx.HTTP_OK)
end

-- 二进制输出（验证码图片）
function M.binary(data, content_type)
    ngx.status = 200
    ngx.header.content_type = content_type or 'application/octet-stream'
    ngx.header['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    ngx.print(data)
    return EXIT(ngx.HTTP_OK)
end

-- 302 跳转
function M.redirect(url)
    ngx.header.location = url
    return EXIT(ngx.HTTP_MOVED_TEMPORARILY)
end

-- 构造阻断页变量
function M.vars(ctx, site, kind, rule_text, type_text, expire)
    local now = util.now()
    return {
        IP = ctx.ip or '-', HOST = ctx.host or '', URI = util.truncate(ctx.uri_raw, 300), TIME = util.iso(now),
        TYPE = type_text or M.type_name(kind), RULE = rule_text or '-', EXPIRE = expire and util.iso(expire) or '',
        SITE = (site and site.name) or '',
    }
end

return M
