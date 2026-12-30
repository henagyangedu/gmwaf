-- gmwaf :: challenge.lua  人机验证（JS 挑战 / 图片验证码）
--
-- CC 触发后不直接封禁，而是要求客户端通过验证：
--   js      ：返回一页脚本，要求计算 FNV-1a(nonce:n) 低 12 位为 0 的 n，写入 Cookie __waf_js=nonce.n 后刷新；
--             引擎校验通过后在共享字典中标记 pass:<ip>（TTL 内跳过 CC 计数）。
--   captcha ：返回验证码页面（图片由 access 阶段直接输出 BMP），提交 __waf_cap_id/__waf_cap_code 校验。
-- 搜索引擎蜘蛛不进入人机验证（engine.lua 已放行）。

local M = {}

local cc = require('cc')
local util = require('util')
local action = require('action')
local captcha = require('captcha')
local events = require('events')

local COOKIE_JS = '__waf_js'
M.COOKIE_JS = COOKIE_JS
local JS_BITS_MASK = 4095 -- 低 12 位

local s_gsub, s_match, s_format = string.gsub, string.match, string.format

local function html_escape(s)
    s = s_gsub(s or '', '&', '&amp;')
    s = s_gsub(s, '<', '&lt;')
    s = s_gsub(s, '>', '&gt;')
    s = s_gsub(s, '"', '&quot;')
    return s
end

local function pass_ttl(cfg, site)
    local t = (site and site.cc and site.cc.pass_ttl) or (cfg.global.cc and cfg.global.cc.pass_ttl) or 1800
    return t
end

local function new_id()
    math.randomseed(math.floor(ngx.now() * 1e6) + ngx.worker.pid())
    return ngx.md5(ngx.now() .. ngx.worker.pid() .. (ngx.var.request_id or '') .. math.random(1, 1073741824))
end

-- ---------------------------------------------------------------------
-- JS 挑战页
-- ---------------------------------------------------------------------
local function js_page(nonce, host)
    return s_format([==[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>安全验证 - %s</title>
<style>body{margin:0;background:#f3f5f8;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.box{max-width:520px;margin:18vh auto 0;background:#fff;border-radius:10px;box-shadow:0 4px 20px rgba(0,0,0,.06);padding:36px 40px;text-align:center}
.spin{width:36px;height:36px;border:3px solid #dcdfe6;border-top-color:#409eff;border-radius:50%%;margin:0 auto 18px;animation:r .9s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}h1{font-size:18px;margin:0 0 12px}p{color:#606266;font-size:14px;line-height:1.7;margin:0}</style></head>
<body><div class="box"><div class="spin"></div><h1>正在进行安全验证</h1><p>检测到访问频率较高，正在验证您的浏览器环境，请稍候…</p>
<noscript><p style="color:#f56c6c;margin-top:14px">验证需要启用 JavaScript，请在浏览器设置中允许 JavaScript 后刷新页面。</p></noscript></div>
<script>
(function(){
  function fnv1a(str){var h=0x811c9dc5;for(var i=0;i<str.length;i++){h^=str.charCodeAt(i);h=Math.imul(h,0x01000193)>>>0;}return h>>>0;}
  var nonce="%s";var n=0;
  try{
    while(n<1000000){var h=fnv1a(nonce+":"+n);if((h&4095)===0)break;n++;}
    document.cookie="%s="+nonce+"."+n+"; path=/; max-age=120";
  }catch(e){document.cookie="%s="+nonce+".0; path=/; max-age=120";}
  setTimeout(function(){location.reload();},150);
})();
</script></body></html>]==], html_escape(host), nonce, COOKIE_JS, COOKIE_JS)
end

-- 校验 JS 票据：nonce 有效（未过期、未被使用）且 PoW 结果正确
local function verify_js_proof(nonce, n)
    if type(nonce) ~= 'string' or #nonce ~= 32 or not nonce:match('^%x+$') then return false end
    if type(n) ~= 'string' or not n:match('^%d+$') then return false end
    local num = tonumber(n)
    if not num or num > 1000000 then return false end
    if not cc.get_challenge(nonce) then return false end
    return (util.fnv1a(nonce .. ':' .. n) % JS_BITS_MASK) == 0
end

-- ---------------------------------------------------------------------
-- 验证码页
-- ---------------------------------------------------------------------
local function captcha_page(id, target, is_retry)
    -- 图片地址：同路径 + 参数，t 用于刷新
    local img = html_escape(target or '/') .. '?__waf_captcha=1&__waf_id=' .. id .. '&t=' .. math.floor(ngx.now() * 1000)
    return s_format([==[<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>安全验证 - 请输入验证码</title>
<style>body{margin:0;background:#f3f5f8;font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#303133}
.box{max-width:420px;margin:14vh auto 0;background:#fff;border-radius:10px;box-shadow:0 4px 20px rgba(0,0,0,.06);padding:36px 40px}
h1{font-size:18px;margin:0 0 8px}p{color:#606266;font-size:14px;margin:0 0 18px}
.row{display:flex;gap:10px;align-items:center;margin-bottom:16px}
input[type=text]{flex:1;height:40px;border:1px solid #dcdfe6;border-radius:6px;padding:0 12px;font-size:16px;letter-spacing:2px;box-sizing:border-box}
img{height:44px;border-radius:6px;cursor:pointer;border:1px solid #ebeef5}
button{height:40px;padding:0 22px;background:#409eff;color:#fff;border:0;border-radius:6px;font-size:14px;cursor:pointer}
.err{color:#f56c6c;font-size:13px;margin:-8px 0 14px}</style></head>
<body><div class="box"><h1>安全验证</h1><p>检测到访问频率较高，请输入下图中的验证码后继续访问。</p>
<form method="POST" action="%s">
<input type="hidden" name="__waf_cap_id" value="%s"><input type="hidden" name="__waf_cap_url" value="%s">
%s
<div class="row"><img id="cap" src="%s" alt="验证码" title="看不清？点击刷新"><input type="text" name="__waf_cap_code" maxlength="4" inputmode="numeric" autocomplete="off" autofocus></div>
<button type="submit">提交验证</button></form></div>
<script>document.getElementById('cap').onclick=function(){this.src=this.src.replace(/t=\d+$/,'t='+Date.now());};</script>
</body></html>]==], html_escape(target or '/'), id, html_escape(target or '/'),
        is_retry and '<div class="err">验证码错误，请重新输入</div>' or '', html_escape(img))
end

-- ---------------------------------------------------------------------
-- 入口 1：端点处理（每次请求都会调用，必须廉价）。返回 true 表示已输出响应
-- ---------------------------------------------------------------------
function M.handle_endpoint(cfg, site, ctx)
    local ngx_var = ngx.var
    -- 1) JS 票据校验
    local js = ngx_var['cookie_' .. COOKIE_JS]
    if type(js) == 'string' and js ~= '' then
        local nonce, n = s_match(js, '^(%x+)%.(%d+)$')
        if nonce and verify_js_proof(nonce, n) then
            cc.delete_challenge(nonce)
            cc.set_pass(ctx.ip, pass_ttl(cfg, site))
            cc.cc_reset(ctx.ip, site.name)
            events.stat_incr('challenge_pass')
        end
    end
    -- 2) 验证码图片
    if ngx_var.arg___waf_captcha then
        local id = ngx_var.arg___waf_id or ''
        local code = cc.get_challenge('cap:' .. id)
        if not code then return action.binary(captcha.render('0000'), 'image/bmp') end
        return action.binary(captcha.render(code), 'image/bmp')
    end
    -- 3) 验证码提交（GET 参数或 POST 表单）
    local cid, ccode, curl = ngx_var.arg___waf_cap_id, ngx_var.arg___waf_cap_code, ngx_var.arg___waf_cap_url
    if (not cid) and ctx.method == 'POST' then
        local ok = pcall(ngx.req.read_body)
        if ok then
            local data = ngx.req.get_body_data()
            if type(data) == 'string' and #data < 4096 then
                cid = cid or s_match(data, '__waf_cap_id=([^&%s]+)')
                ccode = ccode or s_match(data, '__waf_cap_code=([^&%s]+)')
                curl = curl or s_match(data, '__waf_cap_url=([^&%s]+)')
            end
        end
    end
    if cid and ccode then
        cid = util.url_decode(cid, false)
        ccode = util.url_decode(ccode, true)
        local expect = cc.get_challenge('cap:' .. cid)
        if expect and tostring(expect) == ccode then
            cc.delete_challenge('cap:' .. cid)
            cc.set_pass(ctx.ip, pass_ttl(cfg, site))
            cc.cc_reset(ctx.ip, site.name)
            events.stat_incr('captcha_pass')
            local target = curl and util.url_decode(curl, true) or '/'
            if target:sub(1, 1) ~= '/' or target:find('://', 1, true) or target:find('\r', 1, true) or target:find('\n', 1, true) then target = '/' end
            ngx.header['Set-Cookie'] = COOKIE_JS .. '=; path=/; max-age=0'
            return action.redirect(target)
        end
        -- 错误：重新出题
        return M.issue(cfg, site, ctx, 'captcha', true)
    end
    return false
end

-- ---------------------------------------------------------------------
-- 入口 2：下发挑战（返回 EXIT 哨兵）
-- ---------------------------------------------------------------------
function M.issue(cfg, site, ctx, mode, is_retry)
    events.stat_incr('cat:challenge')
    events.stat_incr('challenge_issued')
    local nonce = new_id()
    local html
    if mode == 'js' then
        cc.set_challenge(nonce, 120)
        html = js_page(nonce, ctx.host)
    else
        cc.set_challenge('cap:' .. nonce, 300, captcha.new_code())
        html = captcha_page(nonce, ctx.path or ctx.uri_raw or '/', is_retry)
    end
    ngx.status = 503
    ngx.header.content_type = 'text/html; charset=utf-8'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.say(html)
    return action.EXIT(ngx.HTTP_OK)
end

return M
