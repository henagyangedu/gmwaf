-- gmwaf :: decoder.lua  请求解析与规范化（URI / 参数 / Cookie / 请求体）
--
-- 检测用的"草垛"(haystack)约定：每个键值对一行，形如 "k=v\n"；对值做 URL 解码（最多两层）
-- 与 HTML 实体解码；若二次解码结果不同，则两种形式都纳入，以覆盖双重编码绕过。

local M = {}

local util = require('util')
local s_find, s_sub, s_gsub, s_gmatch, s_match, s_lower, s_byte, s_char = string.find, string.sub, string.gsub, string.gmatch, string.match, string.lower, string.byte, string.char
local floor = math.floor
local t_insert, t_concat = table.insert, table.concat

-- 对单个值生成规范化形式（URL 解码最多两层 + HTML 实体解码 + JSON \uXXXX 转义还原），返回 lines 列表
local function variants(v)
    local out = {}
    local v1 = util.url_decode(v, true)
    v1 = util.html_unescape(v1)
    out[#out + 1] = v1
    if s_find(v1, '%', 1, true) or s_find(v1, '&#', 1, true) or s_find(v1, '%u', 1, true) then
        local v2 = util.html_unescape(util.url_decode(v1, false))
        if v2 ~= v1 then out[#out + 1] = v2 end
    end
    -- JSON 风格转义（\u003c / \/）常见于绕过手法
    if s_find(v1, '\\u', 1, true) or s_find(v1, '\\/', 1, true) then
        local v3 = M.json_unescape(v1)
        if v3 ~= v1 then out[#out + 1] = v3 end
    end
    return out
end

-- 解码 "k=v&k2=v2" 形式的字符串（query / form body）
-- 返回 haystack(string), pairs({{k=,v=,raw=}}), skipped(被参数白名单跳过的数量)
function M.parse_pairs(str, max_pairs, param_wl)
    local lines, pairs_list, skipped = {}, {}, 0
    if type(str) ~= 'string' or str == '' then return '', pairs_list, 0 end
    max_pairs = max_pairs or 512
    local n = 0
    for pair in s_gmatch(str, '[^&]+') do
        n = n + 1
        if n > max_pairs then break end
        local eq = s_find(pair, '=', 1, true)
        local k, v
        if eq then k, v = s_sub(pair, 1, eq - 1), s_sub(pair, eq + 1)
        else k, v = pair, '' end
        local kd = util.html_unescape(util.url_decode(k, true))
        if param_wl and kd ~= '' and param_wl[kd] then
            skipped = skipped + 1
        else
            local entry = { k = kd, v = '', raw = pair }
            local vs = variants(v)
            entry.v = vs[1]
            pairs_list[#pairs_list + 1] = entry
            for i = 1, #vs do lines[#lines + 1] = kd .. '=' .. vs[i] end
        end
    end
    if #lines == 0 then return '', pairs_list, skipped end
    lines[#lines + 1] = ''
    return t_concat(lines, '\n'), pairs_list, skipped
end

-- Cookie 头 -> haystack
function M.parse_cookies(header, max_pairs)
    local lines = {}
    if type(header) ~= 'string' or header == '' then return '' end
    max_pairs = max_pairs or 256
    local n = 0
    for pair in s_gmatch(header, '[^;]+') do
        n = n + 1
        if n > max_pairs then break end
        local eq = s_find(pair, '=', 1, true)
        local k, v
        if eq then k, v = util.trim(s_sub(pair, 1, eq - 1)), s_sub(pair, eq + 1)
        else k, v = util.trim(pair), '' end
        local kd = util.html_unescape(util.url_decode(k, false))
        local vs = variants(v)
        for i = 1, #vs do lines[#lines + 1] = kd .. '=' .. vs[i] end
    end
    if #lines == 0 then return '' end
    lines[#lines + 1] = ''
    return t_concat(lines, '\n')
end

-- JSON 字符串里的 \uXXXX \/ 转义还原（检测用）
function M.json_unescape(s)
    if not s_find(s, '\\u', 1, true) and not s_find(s, '\\/', 1, true) then return s end
    s = s_gsub(s, '\\u(%x%x%x%x)', function(h)
        local cp = tonumber(h, 16)
        if not cp then return '\\u' .. h end
        if cp <= 0xFF then return s_char(cp) end
        if cp < 0x800 then return s_char(0xC0 + math.floor(cp / 64), 0x80 + cp % 64) end
        return s_char(0xE0 + math.floor(cp / 4096), 0x80 + math.floor(cp / 64) % 64, 0x80 + cp % 64)
    end)
    s = s_gsub(s, '\\/', '/')
    return s
end

-- ---------------------------------------------------------------------
-- 路径规范化：解码两层、实体解码、折叠 // 与 /./、解析 ../
-- 返回 decoded_path
-- ---------------------------------------------------------------------
function M.normalize_path(path)
    if type(path) ~= 'string' or path == '' then return '/' end
    local p = util.html_unescape(util.url_decode(path, false))
    if s_find(p, '%', 1, true) or s_find(p, '&#', 1, true) or s_find(p, '%u', 1, true) then
        local p2 = util.html_unescape(util.url_decode(p, false))
        if p2 ~= p then p = p2 end
    end
    p = s_gsub(p, '\\', '/')
    -- 去掉控制字符与空白（攻击者常用换行/空格绕过）
    p = s_gsub(p, '[%c%s]', '')
    -- 解析 . 与 .. 段
    local segs = {}
    for seg in s_gmatch(p, '[^/]+') do
        if seg ~= '.' then
            if seg == '..' then
                segs[#segs] = nil
            else
                segs[#segs + 1] = seg
            end
        end
    end
    if #segs == 0 then return '/' end
    return '/' .. t_concat(segs, '/')
end

-- ---------------------------------------------------------------------
-- 读取并解析请求体。返回 body_info：
--   { hay=string, filenames={...}, truncated=bool, size=number, kind='form'|'multipart'|'text'|'binary'|'none' }
-- 任何内部错误都退化为不扫描（fail-open）。
-- ---------------------------------------------------------------------
local function read_body_file_prefix(path, max)
    local f = io.open(path, 'rb')
    if not f then return '' end
    local data = f:read(max) or ''
    f:close()
    return data
end

local BINARY_CT = { ['application/octet-stream'] = true, ['image/'] = true, ['video/'] = true, ['audio/'] = true, ['font/'] = true, ['multipart/byteranges'] = true }

function M.read_body(max_size)
    local info = { hay = '', filenames = {}, truncated = false, size = 0, kind = 'none' }
    local method = ngx.req.get_method()
    if method ~= 'POST' and method ~= 'PUT' and method ~= 'PATCH' and method ~= 'DELETE' then return info end

    local headers = ngx.req.get_headers()
    local ct = headers['content-type'] or ''
    ct = s_lower(ct)
    if ct == '' then return info end
    for prefix in pairs(BINARY_CT) do
        if #prefix > 0 and s_sub(ct, 1, #prefix) == prefix then info.kind = 'binary'; return info end
    end

    local cl = tonumber(headers['content-length']) or 0
    info.size = cl
    local is_form = s_sub(ct, 1, 33) == 'application/x-www-form-urlencoded'
    local is_multipart = s_sub(ct, 1, 19) == 'multipart/form-data'
    if not (is_form or is_multipart) then
        -- 文本类：json / xml / text / x-www-form 类似类型
        if not (s_sub(ct, 1, 12) == 'application/' or s_sub(ct, 1, 5) == 'text/') then return info end
        if s_find(ct, 'pdf', 1, true) or s_find(ct, 'zip', 1, true) or s_find(ct, 'javascript', 1, true) then return info end
        info.kind = 'text'
    else
        info.kind = is_multipart and 'multipart' or 'form'
    end
    if cl > max_size then info.truncated = true end

    local ok = pcall(ngx.req.read_body)
    if not ok then info.truncated = true; return info end
    local data = ngx.req.get_body_data()
    if not data then
        local fpath = ngx.req.get_body_file()
        if not fpath then return info end
        data = read_body_file_prefix(fpath, max_size)
        if data and cl > max_size then info.truncated = true end
    elseif #data > max_size then
        data = s_sub(data, 1, max_size)
        info.truncated = true
    end
    if not data or data == '' then return info end

    if info.kind == 'form' then
        info.hay = M.parse_pairs(data, 512, nil)
        return info
    end

    if info.kind == 'multipart' then
        -- 提取所有 filename="..."（含转义引号），并限制正文扫描长度
        local names = {}
        for name in s_gmatch(data, '[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]%s*=%s*"([^"]*)"') do
            names[#names + 1] = s_gsub(name, '\\(.)', '%1')
        end
        for name in s_gmatch(data, "[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]%s*=%s*'([^']*)'") do
            names[#names + 1] = name
        end
        info.filenames = names
        local lines = {}
        for i = 1, #names do
            local nm = names[i]
            local v1 = util.html_unescape(util.url_decode(nm, false))
            lines[#lines + 1] = 'filename=' .. v1
            if s_find(v1, '%', 1, true) then lines[#lines + 1] = 'filename=' .. util.url_decode(v1, false) end
        end
        -- 只扫描文本类分段的内容：为简化，直接扫描整体前 max_size 字节（二进制命中特定规则的概率极低）
        lines[#lines + 1] = data
        lines[#lines + 1] = ''
        info.hay = t_concat(lines, '\n')
        return info
    end

    -- text：原始 + JSON 反转义
    local text = data
    local unescaped = M.json_unescape(text)
    if unescaped ~= text then
        info.hay = text .. '\n' .. unescaped
    else
        info.hay = text
    end
    return info
end

return M
