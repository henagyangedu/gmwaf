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
-- 只解码（保留空白与控制字符）：动态分类的 URL 草垛用它，否则 "union select" 之间的空格在规范化时被去掉
function M.decode_path(path)
    if type(path) ~= 'string' or path == '' then return '/' end
    local p = util.html_unescape(util.url_decode(path, false))
    if s_find(p, '%', 1, true) or s_find(p, '&#', 1, true) or s_find(p, '%u', 1, true) then
        local p2 = util.html_unescape(util.url_decode(p, false))
        if p2 ~= p then p = p2 end
    end
    return s_gsub(p, '\\', '/')
end

function M.normalize_path(path)
    local p = M.decode_path(path)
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

-- 内容是否像文本（没有 NUL、控制字符很少）：Content-Type 声称是图片 / 压缩包，但内容是 JSON / 表单 / 脚本时仍要扫描
local function looks_text(s)
    local n = #s
    if n == 0 then return false end
    if n > 256 then s = s_sub(s, 1, 256); n = 256 end
    local ctrl = 0
    for i = 1, n do
        local b = s_byte(s, i)
        if b == 0 then return false end
        if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 and b ~= 12 then ctrl = ctrl + 1 end
    end
    return ctrl * 20 <= n
end

-- 从一段 multipart 内容里提取所有 filename="..." / filename='...'（含转义引号），返回去重后的名字列表
local function extract_filenames(data, names, seen)
    for name in s_gmatch(data, '[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]%s*=%s*"([^"]*)"') do
        name = s_gsub(name, '\\(.)', '%1')
        if not seen[name] then seen[name] = true; names[#names + 1] = name end
    end
    for name in s_gmatch(data, "[Ff][Ii][Ll][Ee][Nn][Aa][Mm][Ee]%s*=%s*'([^']*)'") do
        if not seen[name] then seen[name] = true; names[#names + 1] = name end
    end
    return names
end

-- 读取并解析请求体。返回 body_info：
--   { hay=string, filenames={...}, truncated=bool, size=number, kind='form'|'multipart'|'text'|'binary'|'none', sniffed=bool }
-- 任何内部错误都退化为不扫描（fail-open）。
--   opts.multipart_scan：大体积 multipart（超过 max_size）继续在各分段头里找文件名的最多字节数（0 = 只看前缀）
function M.read_body(max_size, opts)
    local info = { hay = '', filenames = {}, truncated = false, size = 0, kind = 'none', sniffed = false }
    opts = opts or {}
    local mp_scan = tonumber(opts.multipart_scan) or 0
    local method = ngx.req.get_method()
    if method ~= 'POST' and method ~= 'PUT' and method ~= 'PATCH' and method ~= 'DELETE' then return info end

    local headers = ngx.req.get_headers()
    local ct = headers['content-type'] or ''
    ct = s_lower(ct)
    if ct == '' then return info end
    local cl = tonumber(headers['content-length']) or 0
    info.size = cl
    local is_form = s_sub(ct, 1, 33) == 'application/x-www-form-urlencoded'
    local is_multipart = s_sub(ct, 1, 19) == 'multipart/form-data'
    -- skipped：按 Content-Type 不打算扫描（图片 / 视频 / 压缩包 / JS 等）。小体积请求体会先嗅探，内容像文本就照常扫描，
    -- 否则伪造一个 Content-Type 就能跳过请求体检测
    local skipped = false
    if not (is_form or is_multipart) then
        if s_sub(ct, 1, 12) == 'application/' or s_sub(ct, 1, 5) == 'text/' then
            if s_find(ct, 'pdf', 1, true) or s_find(ct, 'zip', 1, true) or s_find(ct, 'javascript', 1, true) then skipped = true end
            info.kind = 'text'
        else
            local binary = false
            for prefix in pairs(BINARY_CT) do
                if #prefix > 0 and s_sub(ct, 1, #prefix) == prefix then binary = true; break end
            end
            if not binary then return info end
            skipped = true; info.kind = 'binary'
        end
        if skipped and cl > max_size then return info end
    else
        info.kind = is_multipart and 'multipart' or 'form'
    end
    if cl > max_size then info.truncated = true end

    local ok = pcall(ngx.req.read_body)
    if not ok then info.truncated = true; return info end
    local data = ngx.req.get_body_data()
    local big, fpath = nil, nil
    if not data then
        fpath = ngx.req.get_body_file()
        if not fpath then return info end
        data = read_body_file_prefix(fpath, max_size)
        if data and cl > max_size then info.truncated = true end
    elseif #data > max_size then
        big = data
        data = s_sub(data, 1, max_size)
        info.truncated = true
    end
    if not data or data == '' then return info end

    if skipped then
        -- 嗅探：内容像文本就按文本 / 表单处理，否则真的当二进制跳过
        if not looks_text(data) then return info end
        info.sniffed = true
        if s_find(ct, 'x-www-form-urlencoded', 1, true) or (not s_find(data, '{', 1, true) and s_match(data, '^[^&=\r\n]{1,256}=[^\r\n]*')) then
            info.kind = 'form'
        else
            info.kind = 'text'
        end
    end

    if info.kind == 'form' then
        info.hay = M.parse_pairs(data, 512, nil)
        return info
    end

    if info.kind == 'multipart' then
        local names, seen = {}, {}
        extract_filenames(data, names, seen)
        -- 超过 max_size 的 multipart：前缀里可能没有文件分段，在内存里的完整数据或临时文件里继续找文件名
        if mp_scan > 0 and (big or fpath) then
            local limit = mp_scan
            if big then
                extract_filenames(s_sub(big, 1, limit), names, seen)
            else
                local f = io.open(fpath, 'rb')
                if f then
                    -- 分块读取，块之间保留 512 字节重叠，跨块的 filename= 不会漏掉；去重由 seen 保证
                    local consumed, chunk_size, overlap = 0, 65536, 512
                    while consumed < limit do
                        local back = consumed > 0 and overlap or 0
                        if not f:seek('set', consumed - back) then break end
                        local chunk = f:read(chunk_size + back)
                        if not chunk or chunk == '' then break end
                        extract_filenames(chunk, names, seen)
                        consumed = consumed - back + #chunk
                        if #chunk < chunk_size + back then break end
                    end
                    f:close()
                end
            end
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

-- ---------------------------------------------------------------------
-- 请求头 → haystack（每行 "名称: 值"，值做 URL / 实体解码）。Cookie 与 User-Agent 各有独立位置，不在此列。
-- 只用于声明了 header 位置的规则（JNDI、OGNL 等常藏在自定义头里）。任何错误退化为空（不检测）。
-- ---------------------------------------------------------------------
function M.header_hay(max_bytes)
    local ok, headers = pcall(ngx.req.get_headers)
    if not ok or type(headers) ~= 'table' then return '' end
    local lines, total = {}, 0
    for k, v in pairs(headers) do
        -- ngx.req.get_headers() 的键是小写 + 下划线（user_agent），统一写成带连字符的形式
        local lk = s_gsub(s_lower(tostring(k)), '_', '-')
        if lk ~= 'cookie' and lk ~= 'user-agent' and lk ~= 'x-gmwaf-test' then
            local vals = type(v) == 'table' and v or { v }
            for _, val in ipairs(vals) do
                local sv = tostring(val)
                if sv ~= '' then
                    local line = lk .. ': ' .. util.html_unescape(util.url_decode(sv, false))
                    total = total + #line
                    lines[#lines + 1] = line
                end
            end
        end
        if total > max_bytes then break end
    end
    return t_concat(lines, '\n')
end

return M
