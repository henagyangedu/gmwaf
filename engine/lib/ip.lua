-- gmwaf :: ip.lua  IP 解析与 CIDR 匹配（IPv4 / IPv6，纯 Lua，不依赖位运算库）

local M = {}

local s_match, s_sub, s_byte, s_char, s_find, s_gmatch, s_gsub = string.match, string.sub, string.byte, string.char, string.find, string.gmatch, string.gsub
local t_concat, ipairs, floor = table.concat, ipairs, math.floor

-- "1.2.3.4" -> 数值 0x01020304，非法返回 nil
function M.ipv4_to_num(s)
    local a, b, c, d = s_match(s, '^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$')
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if not (a and b and c and d) then return nil end
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end

function M.is_ipv4(s) return M.ipv4_to_num(s) ~= nil end
function M.is_ipv6(s) return type(s) == 'string' and s_find(s, ':', 1, true) ~= nil end

-- ---------------------------------------------------------------------
-- 任意 IP -> 16 字节二进制串。IPv4 及 IPv4 映射地址 (::ffff:a.b.c.d) 返回 version 4。
-- 成功返回 bin, version(4|6)；失败返回 nil, err
-- ---------------------------------------------------------------------
local function hex_word(w)
    if not w or #w > 4 or s_find(w, '[^%x]') then return nil end
    return tonumber(w, 16)
end

local function parse_ipv6_words(s)
    local tail_v4
    if s_find(s, '.', 1, true) then
        -- 内嵌 IPv4：最后一个冒号之后为 IPv4
        local last_colon = s_match(s, '^.*():') or 0
        local n = M.ipv4_to_num(s_sub(s, last_colon + 1))
        if not n then return nil, 'bad embedded ipv4' end
        tail_v4 = { floor(n / 65536) % 65536, n % 65536 }
        s = s_sub(s, 1, last_colon - 1)
    end

    local head, tail = {}, {}
    local dbl = s_find(s, '::', 1, true)
    if dbl then
        if s_find(s, '::', dbl + 1, true) then return nil, 'more than one ::' end
        for w in s_gmatch(s_sub(s, 1, dbl - 1), '[^:]+') do head[#head + 1] = hex_word(w) end
        for w in s_gmatch(s_sub(s, dbl + 2), '[^:]+') do tail[#tail + 1] = hex_word(w) end
    else
        for w in s_gmatch(s, '[^:]+') do head[#head + 1] = hex_word(w) end
    end
    for i = 1, #head do local w = head[i]; if not w then return nil, 'bad group' end end
    for i = 1, #tail do local w = tail[i]; if not w then return nil, 'bad group' end end
    if tail_v4 then
        if dbl then tail[#tail + 1] = tail_v4[1]; tail[#tail + 1] = tail_v4[2]
        else head[#head + 1] = tail_v4[1]; head[#head + 1] = tail_v4[2] end
    end

    local words
    if dbl then
        local fill = 8 - #head - #tail
        if fill < 1 then return nil, 'bad length' end
        words = {}
        for i = 1, #head do words[#words + 1] = head[i] end
        for _ = 1, fill do words[#words + 1] = 0 end
        for i = 1, #tail do words[#words + 1] = tail[i] end
    else
        if #head ~= 8 then return nil, 'bad length' end
        words = head
    end
    return words
end

local function v4_bytes(n)
    return s_char(floor(n / 16777216) % 256, floor(n / 65536) % 256, floor(n / 256) % 256, n % 256)
end

-- IPv4 -> 16 字节 ::ffff:a.b.c.d 形式
function M.v4_bin(n)
    return s_char(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF) .. v4_bytes(n)
end

function M.ip_to_bin(s)
    local n = M.ipv4_to_num(s)
    if n then return M.v4_bin(n), 4 end
    local words, err = parse_ipv6_words(s)
    if not words then return nil, err end
    -- IPv4 映射地址按 IPv4 处理
    local mapped = true
    for i = 1, 5 do if words[i] ~= 0 then mapped = false; break end end
    if mapped and words[6] == 0xFFFF then
        return s_char(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF) .. v4_bytes(words[7] * 65536 + words[8]), 4
    end
    local out = {}
    for i = 1, 8 do out[i] = s_char(floor(words[i] / 256), words[i] % 256) end
    return t_concat(out), 6
end

-- ---------------------------------------------------------------------
-- CIDR 条目解析："1.2.3.4" / "10.0.0.0/8" / "2001:db8::/32" / "2001:db8::1"
-- v4cidr: block = 2^(32-b)，net_block = floor(num / block)；匹配即 floor(ip/block) == net_block
-- ---------------------------------------------------------------------
function M.parse_entry(raw)
    if type(raw) ~= 'string' then return nil, 'not string' end
    raw = s_gsub(raw, '^%s+', '')
    raw = s_gsub(raw, '%s+$', '')
    local addr, bits = s_match(raw, '^([^/]+)/(%d%d?%d?)$')
    if not addr then addr = raw end
    local num = M.ipv4_to_num(addr)
    if not num then
        -- 允许以 ::ffff:a.b.c.d 形式书写 IPv4
        local v4 = s_match(addr, '^::ffff:(%d%d?%d?%.%d%d?%d?%.%d%d?%d?%.%d%d?%d?)$')
        if v4 then num = M.ipv4_to_num(v4) end
    end
    if num then
        if not bits then return { kind = 'v4num', num = num, raw = raw } end
        bits = tonumber(bits)
        if not bits or bits < 0 or bits > 32 then return nil, 'bad prefix' end
        if bits == 32 then return { kind = 'v4num', num = num, raw = raw } end
        local block = 2 ^ (32 - bits)
        return { kind = 'v4cidr', bits = bits, block = block, num = num, net_block = floor(num / block), raw = raw }
    end
    local bin = M.ip_to_bin(addr)
    if not bin then return nil, 'bad ip' end
    if not bits then return { kind = 'v6bin', bin = bin, raw = raw } end
    bits = tonumber(bits)
    if not bits or bits < 0 or bits > 128 then return nil, 'bad prefix' end
    if bits == 128 then return { kind = 'v6bin', bin = bin, raw = raw } end
    return { kind = 'v6cidr', bits = bits, bin = bin, raw = raw }
end

-- 两个 16 字节串的前 bits 位是否相同
function M.prefix_eq(a, b, bits)
    local full = floor(bits / 8)
    if full > 0 and s_sub(a, 1, full) ~= s_sub(b, 1, full) then return false end
    local rem = bits % 8
    if rem == 0 then return true end
    local i = full + 1
    local shift = 8 - rem
    return floor(s_byte(a, i) / 2 ^ shift) == floor(s_byte(b, i) / 2 ^ shift)
end

-- ---------------------------------------------------------------------
-- 批量匹配器：精确项哈希查找 + CIDR 线性扫描
-- list: { {ip="10.0.0.0/8", expire=0, ...}, ... }
-- ---------------------------------------------------------------------
function M.build_matcher(list)
    local m = { exact4 = {}, exact6 = {}, cidr4 = {}, cidr6 = {}, count = 0, bad = {} }
    if type(list) ~= 'table' then return m end
    for _, item in ipairs(list) do
        -- 条目可以是 {ip=..} 表，也可以直接是 "1.2.3.4" / "10.0.0.0/8" 字符串（如全局 trusted_proxies）
        local raw = type(item) == 'table' and (item.ip or item.cidr or item.addr) or item
        local e = M.parse_entry(raw)
        if e then
            e.item = type(item) == 'table' and item or { ip = raw }
            e.expire = tonumber(item.expire) or 0
            if e.kind == 'v4num' then m.exact4[e.num] = e
            elseif e.kind == 'v4cidr' then m.cidr4[#m.cidr4 + 1] = e
            elseif e.kind == 'v6bin' then m.exact6[e.bin] = e
            elseif e.kind == 'v6cidr' then m.cidr6[#m.cidr6 + 1] = e end
            m.count = m.count + 1
        else
            m.bad[#m.bad + 1] = tostring(raw)
        end
    end
    return m
end

-- 返回命中的 entry（含 .item）或 nil。ip_num / ip_bin 二选一传入。
function M.match(m, ip_num, ip_bin, now)
    if not m or m.count == 0 then return nil end
    now = now or ngx.now()
    local hit
    if ip_num then
        hit = m.exact4[ip_num]
        if not hit then
            for i = 1, #m.cidr4 do
                local e = m.cidr4[i]
                if e.bits == 0 or floor(ip_num / e.block) == e.net_block then hit = e; break end
            end
        end
    elseif ip_bin then
        hit = m.exact6[ip_bin]
        if not hit then
            for i = 1, #m.cidr6 do
                local e = m.cidr6[i]
                if M.prefix_eq(ip_bin, e.bin, e.bits) then hit = e; break end
            end
        end
    end
    if hit and hit.expire > 0 and now > hit.expire then return nil end
    return hit
end

return M
