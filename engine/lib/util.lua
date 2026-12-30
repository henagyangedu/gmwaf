-- gmwaf :: util.lua  通用工具（纯 Lua，Lua 5.1 / LuaJIT）

local M = {}

local bit = require('bit')
local s_sub, s_find, s_gsub, s_byte, s_char, s_rep, s_format, s_lower, s_match = string.sub, string.find, string.gsub, string.byte, string.char, string.rep, string.format, string.lower, string.match
local t_insert, t_concat = table.insert, table.concat
local floor = math.floor

-- 截断字符串（按字节），超长时追加省略号
function M.truncate(s, n)
    if type(s) ~= 'string' then return '' end
    if #s <= n then return s end
    return s_sub(s, 1, n) .. '...'
end

function M.trim(s)
    if type(s) ~= 'string' then return '' end
    s = s_gsub(s, '^%s+', '')
    return (s_gsub(s, '%s+$', ''))
end

-- HTML 转义：阻断页 / 验证页输出请求相关内容（URI、Host 等）前必须调用，防止反射型 XSS
function M.html_escape(s)
    if type(s) ~= 'string' then return '' end
    if not s_find(s, '[&<>"\']') then return s end
    return (s_gsub(s, '[&<>"\']', { ['&'] = '&amp;', ['<'] = '&lt;', ['>'] = '&gt;', ['"'] = '&quot;', ["'"] = '&#39;' }))
end

function M.startswith(s, p) return s_sub(s, 1, #p) == p end
function M.endswith(s, p) return #s >= #p and s_sub(s, -#p) == p end

-- 当前 Unix 时间戳（整秒）
function M.now() return floor(ngx.now()) end

-- ISO 时间（本地时区），形如 2026-12-29 18:00:00
function M.iso(ts) return os.date('%Y-%m-%d %H:%M:%S', ts or M.now()) end

-- ---------------------------------------------------------------------
-- URL 解码：支持 %XX、%uXXXX，可选把 '+' 视为空格。对畸形输入容错（原样保留）。
-- ---------------------------------------------------------------------
local function hex_pair(h)
    local v = tonumber(h, 16)
    if not v then return nil end
    return s_char(v)
end

function M.url_decode(s, plus_as_space)
    if type(s) ~= 'string' or s == '' then return s or '' end
    if s_find(s, '%u', 1, true) then
        s = s_gsub(s, '%%u([0-9a-fA-F][0-9a-fA-F])([0-9a-fA-F][0-9a-fA-F])', function(h, l)
            local v = tonumber(h .. l, 16)
            if not v then return '%u' .. h .. l end
            -- 只处理码点 <= 0xFF 的情形（攻击常用 %u0027 等），其余按 UTF-8 编码
            if v <= 0xFF then return s_char(v) end
            if v < 0x800 then return s_char(0xC0 + floor(v / 64), 0x80 + v % 64) end
            return s_char(0xE0 + floor(v / 4096), 0x80 + floor(v / 64) % 64, 0x80 + v % 64)
        end)
    end
    if s_find(s, '%', 1, true) then
        s = s_gsub(s, '%%([0-9a-fA-F][0-9a-fA-F])', hex_pair)
    end
    if plus_as_space and s_find(s, '+', 1, true) then
        s = s_gsub(s, '+', ' ')
    end
    return s
end

-- ---------------------------------------------------------------------
-- 极简 HTML 实体解码（仅用于检测：攻击者常用 &#x3C;script 规避）
-- ---------------------------------------------------------------------
local NAMED = { lt = '<', gt = '>', quot = '"', apos = "'", amp = '&', nbsp = ' ', Tab = '\t', NewLine = '\n' }

function M.html_unescape(s)
    if type(s) ~= 'string' or not s_find(s, '&', 1, true) then return s or '' end
    s = s_gsub(s, '&#[xX](%x+);', function(h)
        local v = tonumber(h, 16)
        if not v or v > 0x10FFFF then return '' end
        if v <= 0xFF then return s_char(v) end
        if v < 0x800 then return s_char(0xC0 + floor(v / 64), 0x80 + v % 64) end
        if v < 0x10000 then return s_char(0xE0 + floor(v / 4096), 0x80 + floor(v / 64) % 64, 0x80 + v % 64) end
        return s_char(0xF0 + floor(v / 262144), 0x80 + floor(v / 4096) % 64, 0x80 + floor(v / 64) % 64, 0x80 + v % 64)
    end)
    s = s_gsub(s, '&(#?%w+);', function(n)
        if n:sub(1, 1) == '#' then
            local v = tonumber(n:sub(2))
            return v and v <= 0xFF and s_char(v) or ''
        end
        return NAMED[n] or ('&' .. n .. ';')
    end)
    return s
end

-- ---------------------------------------------------------------------
-- 取路径扩展名（小写，不含点），无扩展名返回 ''
-- ---------------------------------------------------------------------
function M.get_ext(path)
    path = type(path) == 'string' and path or ''
    -- 去掉查询串与片段
    local q = s_find(path, '?', 1, true)
    if q then path = s_sub(path, 1, q - 1) end
    local h = s_find(path, '#', 1, true)
    if h then path = s_sub(path, 1, h - 1) end
    local name = s_match(path, '([^/\\]+)$') or ''
    local dot = s_match(name, '^.*()%.') -- 最后一个点的位置
    if not dot then return '' end
    local ext = s_lower(s_sub(name, dot + 1))
    if #ext > 8 or #ext == 0 or s_find(ext, '[^%w]') then return '' end
    return ext
end

-- ---------------------------------------------------------------------
-- FNV-1a 32 位散列（与前端 JS 挑战脚本保持一致，用于人机验证）
-- ---------------------------------------------------------------------
local bxor_, lshift = bit.bxor, bit.lshift

function M.fnv1a(str)
    local h = 0x811c9dc5
    for i = 1, #str do
        h = bxor_(h, s_byte(str, i))
        if h < 0 then h = h + 4294967296 end
        -- (h * 0x01000193) mod 2^32 = h*0x193 + (h << 24) mod 2^32，拆分以保证双精度精确
        local ls = lshift(h, 24)
        if ls < 0 then ls = ls + 4294967296 end
        h = (h * 0x193 + ls) % 4294967296
    end
    return h
end

-- 规范化 IP 表示：IPv4 映射地址 ::ffff:a.b.c.d 还原为点分形式；小写；去空白
function M.normalize_ip(s)
    if type(s) ~= 'string' then return s end
    s = s_gsub(s, '^%s+', ''); s = s_gsub(s, '%s+$', '')
    local v4 = s_match(s, '^::ffff:(%d%d?%d?%.%d%d?%d?%.%d%d?%d?%.%d%d?%d?)$')
    if v4 then return v4 end
    return s_lower(s)
end

return M
