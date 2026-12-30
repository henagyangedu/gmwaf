-- gmwaf :: json.lua
-- 纯 Lua 的 JSON 编码/解码（Lua 5.1 / LuaJIT），本机 nginx 未编译 cjson，故自带实现。
-- 编码时会把非法 UTF-8 字节替换为 '?'，保证输出可被标准 JSON 解析器读取。

local M = {}

local type, pairs, tonumber, tostring, error = type, pairs, tonumber, tostring, error
local s_format, s_char, s_rep, s_sub, s_byte, s_find, s_gsub = string.format, string.char, string.rep, string.sub, string.byte, string.find, string.gsub
local t_insert, t_concat = table.insert, table.concat
local floor = math.floor
local pinf = 1 / 0
local bit_lshift = require('bit').lshift

-- ---------------------------------------------------------------------
-- UTF-8 清洗：非法字节替换为 '?'
-- ---------------------------------------------------------------------
local function utf8_sanitize(s)
    -- 快速路径：纯 ASCII 直接返回
    if not s_find(s, '[\128-\255]') then return s end
    local out, i, n, bad = {}, 1, #s, 0
    while i <= n do
        local c = s_byte(s, i)
        if c < 0x80 then
            out[#out + 1] = s_char(c); i = i + 1
        elseif c >= 0xC2 and c <= 0xDF then
            local c2 = s_byte(s, i + 1)
            if c2 and c2 >= 0x80 and c2 <= 0xBF then
                out[#out + 1] = s_sub(s, i, i + 1); i = i + 2
            else out[#out + 1] = '?'; i = i + 1; bad = bad + 1 end
        elseif c >= 0xE0 and c <= 0xEF then
            local c2, c3 = s_byte(s, i + 1), s_byte(s, i + 2)
            if c2 and c3 and c2 >= 0x80 and c2 <= 0xBF and c3 >= 0x80 and c3 <= 0xBF
                and not (c == 0xE0 and c2 < 0xA0) and not (c == 0xED and c2 >= 0xA0) then
                out[#out + 1] = s_sub(s, i, i + 2); i = i + 3
            else out[#out + 1] = '?'; i = i + 1; bad = bad + 1 end
        elseif c >= 0xF0 and c <= 0xF4 then
            local c2, c3, c4 = s_byte(s, i + 1), s_byte(s, i + 2), s_byte(s, i + 3)
            if c2 and c3 and c4 and c2 >= 0x80 and c2 <= 0xBF and c3 >= 0x80 and c3 <= 0xBF and c4 >= 0x80 and c4 <= 0xBF
                and not (c == 0xF0 and c2 < 0x90) and not (c == 0xF4 and c2 >= 0x90) then
                out[#out + 1] = s_sub(s, i, i + 3); i = i + 4
            else out[#out + 1] = '?'; i = i + 1; bad = bad + 1 end
        else
            out[#out + 1] = '?'; i = i + 1; bad = bad + 1
        end
        if bad > 64 then out[#out + 1] = s_sub(s, i); break end
    end
    return t_concat(out)
end

-- ---------------------------------------------------------------------
-- 编码
-- ---------------------------------------------------------------------
local ESC = { ['"'] = '\\"', ['\\'] = '\\\\', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t' }

local function encode_string(s)
    s = utf8_sanitize(s)
    s = s_gsub(s, '["\\\n\r\t]', ESC)
    s = s_gsub(s, '[%c]', function(c) return s_format('\\u%04x', s_byte(c)) end)
    return '"' .. s .. '"'
end

-- 判断 table 是否为数组（顺序输出），空表按数组处理
local function is_array(t)
    local n = 0
    for k in pairs(t) do
        if type(k) ~= 'number' then return false end
        n = n + 1
    end
    return n == #t or n == 0
end

local encode -- forward

local function encode_number(v)
    if v ~= v or v == pinf or v == -pinf then return 'null' end
    if v == floor(v) and math.abs(v) < 1e15 then
        return s_format('%d', v)
    end
    return s_format('%.14g', v)
end

encode = function(val, out)
    local t = type(val)
    if t == 'nil' then out[#out + 1] = 'null'
    elseif t == 'boolean' then out[#out + 1] = val and 'true' or 'false'
    elseif t == 'number' then out[#out + 1] = encode_number(val)
    elseif t == 'string' then out[#out + 1] = encode_string(val)
    elseif t == 'table' then
        if is_array(val) then
            out[#out + 1] = '['
            for i = 1, #val do
                if i > 1 then out[#out + 1] = ',' end
                encode(val[i], out)
            end
            out[#out + 1] = ']'
        else
            out[#out + 1] = '{'
            local first = true
            for k, v in pairs(val) do
                if type(k) == 'string' then
                    if not first then out[#out + 1] = ',' end
                    first = false
                    out[#out + 1] = encode_string(k)
                    out[#out + 1] = ':'
                    encode(v, out)
                end
            end
            out[#out + 1] = '}'
        end
    else
        out[#out + 1] = 'null'
    end
end

function M.encode(val)
    local out = {}
    encode(val, out)
    return t_concat(out)
end

-- ---------------------------------------------------------------------
-- 解码（递归下降，支持对象/数组/字符串转义/数字/字面量）
-- ---------------------------------------------------------------------
local decode_value -- forward

local function skip_ws(s, pos)
    local _, e = s_find(s, '^[ \t\r\n]*', pos)
    return e + 1
end

local function parse_string(s, pos)
    -- s[pos] == '"'
    local out = {}
    pos = pos + 1
    local n = #s
    while pos <= n do
        local c = s_sub(s, pos, pos)
        if c == '"' then return t_concat(out), pos + 1 end
        if c == '\\' then
            local d = s_sub(s, pos + 1, pos + 1)
            pos = pos + 2
            if d == 'n' then out[#out + 1] = '\n'
            elseif d == 't' then out[#out + 1] = '\t'
            elseif d == 'r' then out[#out + 1] = '\r'
            elseif d == 'b' then out[#out + 1] = '\b'
            elseif d == 'f' then out[#out + 1] = '\f'
            elseif d == '/' then out[#out + 1] = '/'
            elseif d == '\\' then out[#out + 1] = '\\'
            elseif d == '"' then out[#out + 1] = '"'
            elseif d == 'u' then
                local hex = s_sub(s, pos, pos + 3)
                local cp = tonumber(hex, 16)
                pos = pos + 4
                if cp and cp >= 0xD800 and cp <= 0xDBFF and s_sub(s, pos, pos + 1) == '\\u' then
                    local lo = tonumber(s_sub(s, pos + 2, pos + 5), 16)
                    if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                        cp = 0x10000 + bit_lshift(cp - 0xD800, 10) + (lo - 0xDC00)
                        pos = pos + 6
                    end
                end
                if not cp then
                    out[#out + 1] = '?'
                elseif cp < 0x80 then out[#out + 1] = s_char(cp)
                elseif cp < 0x800 then out[#out + 1] = s_char(0xC0 + floor(cp / 64), 0x80 + cp % 64)
                elseif cp < 0x10000 then out[#out + 1] = s_char(0xE0 + floor(cp / 4096), 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64)
                else out[#out + 1] = s_char(0xF0 + floor(cp / 262144), 0x80 + floor(cp / 4096) % 64, 0x80 + floor(cp / 64) % 64, 0x80 + cp % 64) end
            else
                out[#out + 1] = d
            end
        else
            -- 连续普通字符成批拷贝
            local nxt = s_find(s, '[\\"]', pos)
            if not nxt then out[#out + 1] = s_sub(s, pos); pos = n + 1
            else out[#out + 1] = s_sub(s, pos, nxt - 1); pos = nxt end
        end
    end
    error('unterminated string')
end

local function parse_number(s, pos)
    local e
    local _, e1 = s_find(s, '^-?%d+%.?%d*[eE]?[-+]?%d*', pos); e = e1
    local num = tonumber(s_sub(s, pos, e))
    if not num then error('invalid number at ' .. pos) end
    return num, e + 1
end

decode_value = function(s, pos)
    pos = skip_ws(s, pos)
    local c = s_sub(s, pos, pos)
    if c == '{' then
        local obj = {}
        pos = skip_ws(s, pos + 1)
        if s_sub(s, pos, pos) == '}' then return obj, pos + 1 end
        while true do
            pos = skip_ws(s, pos)
            if s_sub(s, pos, pos) ~= '"' then error('expected key at ' .. pos) end
            local k
            k, pos = parse_string(s, pos)
            pos = skip_ws(s, pos)
            if s_sub(s, pos, pos) ~= ':' then error('expected ":" at ' .. pos) end
            local v
            v, pos = decode_value(s, pos + 1)
            obj[k] = v
            pos = skip_ws(s, pos)
            local d = s_sub(s, pos, pos)
            if d == ',' then pos = pos + 1
            elseif d == '}' then return obj, pos + 1
            else error('expected "," or "}" at ' .. pos) end
        end
    elseif c == '[' then
        local arr = {}
        pos = skip_ws(s, pos + 1)
        if s_sub(s, pos, pos) == ']' then return arr, pos + 1 end
        while true do
            local v
            v, pos = decode_value(s, pos)
            arr[#arr + 1] = v
            pos = skip_ws(s, pos)
            local d = s_sub(s, pos, pos)
            if d == ',' then pos = pos + 1
            elseif d == ']' then return arr, pos + 1
            else error('expected "," or "]" at ' .. pos) end
        end
    elseif c == '"' then
        return parse_string(s, pos)
    elseif c == 't' then
        if s_sub(s, pos, pos + 3) == 'true' then return true, pos + 4 end
        error('invalid literal')
    elseif c == 'f' then
        if s_sub(s, pos, pos + 4) == 'false' then return false, pos + 5 end
        error('invalid literal')
    elseif c == 'n' then
        if s_sub(s, pos, pos + 3) == 'null' then return nil, pos + 4 end
        error('invalid literal')
    elseif c == '-' or c:match('%d') then
        return parse_number(s, pos)
    end
    error('unexpected character "' .. c .. '" at ' .. pos)
end

function M.decode(str)
    if type(str) ~= 'string' then return nil, 'expected string' end
    local ok, v, pos = pcall(decode_value, str, 1)
    if not ok then return nil, tostring(v) end
    local rest = s_sub(str, skip_ws(str, pos))
    if rest ~= '' then return nil, 'trailing garbage' end
    return v
end

-- 从文件读取并解码 JSON；失败返回 nil, err
function M.decode_file(path)
    local f, err = io.open(path, 'rb')
    if not f then return nil, err end
    local body = f:read('*a')
    f:close()
    return M.decode(body)
end

return M
