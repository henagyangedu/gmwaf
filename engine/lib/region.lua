-- gmwaf :: region.lua  IP 归属地解析（ip2region xdb 离线库）与地区限制
--
-- xdb 文件：/www/server/gmwaf/data/ip2region_v4.xdb（IPv4，格式 v2/v3，Vector 索引）。
-- 每个 worker 首次需要时整文件载入内存（约 11MB），之后纯内存查找（向量索引 + 二分），无 IO。
-- 仅当任一站点或全局开启了地区限制时才会触发加载；文件缺失时地区限制自动失效（放行），其余功能不受影响。
--
-- 地区限制配置（site.region 优先，否则 global.region）：
--   { enabled = true, mode = 'deny'|'allow', areas = { '中国', '广东', '国外', '欧洲', '欧美日', ... } }
--   deny  : 命中地区的请求被拦截（黑名单）；allow : 仅允许命中地区的请求（白名单）。两者只能选一种。
--   内置地区：
--     国内 = 中国（含港澳台）            中国大陆 / 大陆 / 内地 = 中国（不含港澳台）
--     港澳 = 香港 + 澳门                 台湾                   港澳台 = 香港 + 澳门 + 台湾
--     国外 / 海外 / 境外 = 中国以外      内网 / 局域网 / 私网 = 内网地址（默认不受限制）
--     大洲：亚洲 欧洲 非洲 北美洲 南美洲 大洋洲 南极洲；中东 = 常用中东国家组合
--   国家：写中文名（美国）或 ISO 代码（US），按 IP 库的 ISO 字段匹配（国家表见 countries.lua）。
--   省份：全称或前缀简称（广东 ≈ 广东省）；城市同理（杭州 ≈ 杭州市）。
--   自定义分组（conf/region_groups.json，控制台维护）：按分组名匹配其成员，成员不能是另一个分组。

local M = {}

local base = WAF_BASE or '/www/server/gmwaf'
local XDB_PATH = base .. '/data/ip2region_v4.xdb'
local META_PATH = base .. '/data/ip2region_v4.meta'

local countries = require('countries')

local s_byte, s_sub, s_match = string.byte, string.sub, string.match
local floor = math.floor
local s_lower, s_upper = string.lower, string.upper

-- 每个 worker 的缓存
local buf = nil          -- xdb 全文件内容
local buf_size = 0
local xdb_ver = 3        -- 2: IP 为网络序、归属地 "国家|区域|省份|城市|ISP"；3: IP 为小端序、归属地 "国家|省份|城市|ISP|ISO"
local load_err = nil
local load_err_logged = false
local meta_seen = nil
local meta_checked_at = 0
local lookups = 0
local lookup_err = 0

local HEADER = 256
local SEG = 14

-- ---------------------------------------------------------------------
-- xdb 读取
-- ---------------------------------------------------------------------
local function u16(s, i)
    local a, b = s_byte(s, i, i + 1)
    return a + b * 256
end

local function u32(s, i)
    local a, b, c, d = s_byte(s, i, i + 3)
    return a + b * 256 + c * 65536 + d * 16777216
end

local function u32be(s, i)
    local a, b, c, d = s_byte(s, i, i + 3)
    return a * 16777216 + b * 65536 + c * 256 + d
end

-- 读取 meta 文件内容（守护进程在安装/更新 IP 库后写入，用于通知引擎重新加载）
local function read_meta()
    local f = io.open(META_PATH, 'rb')
    if not f then return nil end
    local s = f:read('*a')
    f:close()
    return (s and s ~= '') and s or nil
end

local function unload()
    buf = nil
    buf_size = 0
end

local function load()
    if buf then return true end
    local f, err = io.open(XDB_PATH, 'rb')
    if not f then
        load_err = '无法打开 ' .. XDB_PATH .. ': ' .. tostring(err)
        return false
    end
    local data = f:read('*a')
    f:close()
    if type(data) ~= 'string' or #data <= HEADER + 524288 then
        load_err = 'xdb 文件过小或为空: ' .. XDB_PATH
        return false
    end
    local ver = u16(data, 1)
    if ver ~= 2 and ver ~= 3 then
        load_err = '不支持的 xdb 版本: ' .. tostring(ver)
        return false
    end
    if u16(data, 3) ~= 1 then
        load_err = '不支持的索引类型（仅支持 Vector 索引）'
        return false
    end
    if ver >= 3 and u16(data, 17) ~= 4 then
        load_err = '不是 IPv4 库（IP version = ' .. tostring(u16(data, 17)) .. '）'
        return false
    end
    local start_p, end_p = u32(data, 9), u32(data, 13)
    if start_p == 0 or end_p <= start_p or end_p > #data then
        load_err = 'xdb 索引范围非法'
        return false
    end
    buf = data
    buf_size = #data
    xdb_ver = ver
    load_err = nil
    return true
end

-- 每 60 秒检查一次 meta，变化则卸载缓存（下次使用时重新加载）
local function maybe_reload()
    local now = ngx and ngx.now() or os.time()
    if now - meta_checked_at < 60 then return end
    meta_checked_at = now
    local m = read_meta()
    if m ~= meta_seen then
        meta_seen = m
        if buf then unload() end
    end
end

-- 查询 IPv4 归属地；无结果返回 ''
function M.lookup(ip_addr)
    if type(ip_addr) ~= 'string' then return '' end
    if not buf then
        if not load() then
            lookup_err = lookup_err + 1
            if not load_err_logged then
                load_err_logged = true
                ngx.log(ngx.WARN, '[gmwaf] region: ', load_err)
            end
            return ''
        end
        if load_err_logged then
            load_err_logged = false
            ngx.log(ngx.INFO, '[gmwaf] region: ip2region 已加载 ', buf_size, ' 字节（格式 v', xdb_ver, '）')
        end
    end
    local a, b, c, d = s_match(ip_addr, '^(%d+)%.(%d+)%.(%d+)%.(%d+)$')
    if not a then return '' end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return '' end
    lookups = lookups + 1
    -- 向量索引：偏移 = 256(头) + 第一字节*256*8 + 第二字节*8 → [sPtr u32][ePtr u32)
    local idx = HEADER + a * 2048 + b * 8
    local s_ptr, e_ptr = u32(buf, idx + 1), u32(buf, idx + 5)
    if s_ptr == 0 or e_ptr == 0 then return '' end
    local be = xdb_ver < 3
    -- IP 的数值形式（a.b.c.d → a*2^24 + b*2^16 + c*2^8 + d）；v3 段索引以小端序存储该数值，v2 以网络序存储
    local target = a * 16777216 + b * 65536 + c * 256 + d
    local l, h = 0, floor((e_ptr - s_ptr) / SEG) - 1
    while l <= h do
        local m = floor((l + h) / 2)
        local p = s_ptr + m * SEG + 1
        local sip, eip
        if be then sip, eip = u32be(buf, p), u32be(buf, p + 4) else sip, eip = u32(buf, p), u32(buf, p + 4) end
        if target < sip then
            h = m - 1
        elseif target > eip then
            l = m + 1
        else
            local dlen = u16(buf, p + 8)
            local dptr = u32(buf, p + 10)
            if dlen == 0 or dptr + dlen > buf_size then return '' end
            return s_sub(buf, dptr + 1, dptr + dlen)
        end
    end
    return ''
end

-- ---------------------------------------------------------------------
-- 地区匹配
-- ---------------------------------------------------------------------
local function split_fields(r)
    local out = {}
    local pos = 1
    while true do
        local p = r:find('|', pos, true)
        if not p then
            out[#out + 1] = s_sub(r, pos)
            break
        end
        out[#out + 1] = s_sub(r, pos, p - 1)
        pos = p + 1
    end
    return out
end

-- 归属地字段 → { country, province, city, isp, code }
-- v3（库版本 ≥ 3）："国家|省份|城市|ISP|ISO"；v2："国家|区域|省份|城市|ISP"，国外写作 "0|0|0|国家|0"
local function parse_fields(r, ver)
    local f = split_fields(r)
    local country, province, city, isp, code
    if (ver or xdb_ver) >= 3 then
        country, province, city, isp, code = f[1] or '', f[2] or '', f[3] or '', f[4] or '', f[5] or ''
    else
        country, province, city, isp, code = f[1] or '', f[3] or '', f[4] or '', f[5] or '', ''
        if (country == '' or country == '0') and f[4] ~= nil and f[4] ~= '' and f[4] ~= '0' then country, city = f[4], '' end
    end
    -- 没有 ISO 代码（v2 库）时按国家名推导
    if code == '' and country ~= '' and country ~= '0' then
        code = countries.zh[country] or countries.en[s_lower(country)] or ''
    end
    return { country = country, province = province, city = city, isp = isp, code = code }
end
M.parse = parse_fields

local CODES = countries.codes
local ZH, EN = countries.zh, countries.en
local MIDDLE_EAST = countries.middle_east
local CONTINENTS = {}
for _, c in ipairs(countries.continents) do CONTINENTS[c] = true end
CONTINENTS['中东'] = true

-- 港澳台：IP 库中港澳台的国家是"中国"、ISO 为 CN（省份 = 香港特别行政区 / 澳门特别行政区 / 台湾省），
-- 按省份前缀识别；把港澳台写成独立地区（ISO 为 HK/MO/TW）的旧数据按 ISO 识别
local HMT = { { '香港', 'hk' }, { '澳门', 'mo' }, { '台湾', 'tw' } }
local HMT_CODE = { HK = 'hk', MO = 'mo', TW = 'tw' }

local function hmt_of(p)
    local h = HMT_CODE[p.code]
    if h then return h end
    local prov = p.province
    for i = 1, #HMT do
        if s_sub(prov, 1, #HMT[i][1]) == HMT[i][1] then return HMT[i][2] end
    end
    return nil
end

local function is_lan(p)
    return p.country == '0' or p.country == 'Reserved' or p.country == '内网IP' or p.province == '内网IP'
end

local function is_china(p)
    return p.country == '中国' or p.code == 'CN' or hmt_of(p) ~= nil
end

local function is_abroad(p)
    return p.country ~= '' and not is_china(p) and not is_lan(p)
end

-- 内置地区、大洲、国家；命中返回 true
local function match_builtin(area, p)
    if area == '国外' or area == '海外' or area == '境外' or area == '国外IP' then return is_abroad(p) end
    if area == '国内' then return is_china(p) end
    if area == '中国大陆' or area == '大陆' or area == '内地' or area == '中国内地' then return is_china(p) and not hmt_of(p) end
    if area == '港澳台' then return hmt_of(p) ~= nil end
    if area == '港澳' then local h = hmt_of(p); return h == 'hk' or h == 'mo' end
    if area == '香港' then return hmt_of(p) == 'hk' end
    if area == '澳门' then return hmt_of(p) == 'mo' end
    if area == '台湾' then return hmt_of(p) == 'tw' end
    if area == '内网' or area == '局域网' or area == '私网' then return is_lan(p) end
    if CONTINENTS[area] then
        if area == '中东' then return MIDDLE_EAST[p.code] == true end
        return CODES[p.code] == area
    end
    -- 国家：中文名 / 英文名 / ISO 代码
    local code = ZH[area]
    if not code then
        local lower = s_lower(area)
        code = EN[lower] or (#area == 2 and s_upper(lower) or nil)
    end
    if not code then return false end
    local h = HMT_CODE[code]
    if h then return hmt_of(p) == h end
    return p.code == code
end

-- 中国省级行政区全称（与 daemon/internal/config/region_groups.go 的 ProvinceNames 保持一致）
local PROVINCES = {
    '北京市', '天津市', '上海市', '重庆市', '河北省', '山西省', '辽宁省', '吉林省', '黑龙江省', '江苏省', '浙江省', '安徽省',
    '福建省', '江西省', '山东省', '河南省', '湖北省', '湖南省', '广东省', '海南省', '四川省', '贵州省', '云南省', '陕西省',
    '甘肃省', '青海省', '台湾省', '内蒙古自治区', '广西壮族自治区', '西藏自治区', '宁夏回族自治区', '新疆维吾尔自治区',
    '香港特别行政区', '澳门特别行政区',
}
M.PROVINCES = PROVINCES

-- 省份 / 城市 / 国家名的字面匹配（前缀：广东 ≈ 广东省，杭州 ≈ 杭州市）
local function match_name(area, p)
    local n = #area
    -- 写的是省份简称时只与省份字段比较，避免误中同名城市（如青海的海南藏族自治州）
    for i = 1, #PROVINCES do
        if s_sub(PROVINCES[i], 1, n) == area then return s_sub(p.province, 1, n) == area end
    end
    local f = p.province
    if f ~= '' and f ~= '0' and (f == area or s_sub(f, 1, n) == area) then return true end
    f = p.city
    if f ~= '' and f ~= '0' and (f == area or s_sub(f, 1, n) == area) then return true end
    f = p.country
    return f ~= '' and f ~= '0' and (f == area or s_sub(f, 1, n) == area)
end

-- 地区是否命中某个归属地。groups：分组名 → 成员列表（自定义分组只在内置地区与名称都未命中时展开，成员不嵌套分组）
function M.match_area(area, p, groups)
    if type(area) ~= 'string' or area == '' then return false end
    if match_builtin(area, p) or match_name(area, p) then return true end
    local members = groups and groups[area]
    if members then
        for i = 1, #members do
            local m = members[i]
            if m ~= area and (match_builtin(m, p) or match_name(m, p)) then return true end
        end
    end
    return false
end

-- 私网 / 回环 / 链路本地地址不做地区限制（无法查询归属地）
local function is_private(ip_addr)
    if ip_addr == '127.0.0.1' or ip_addr:sub(1, 4) == '127.' then return true end
    if ip_addr:sub(1, 3) == '10.' then return true end
    if ip_addr:sub(1, 7) == '192.168' then return true end
    if ip_addr:sub(1, 6) == '172.1' or ip_addr:sub(1, 6) == '172.2' or ip_addr:sub(1, 6) == '172.3' then
        local second = tonumber(ip_addr:sub(5, 7):match('%d+'))
        if second and second >= 16 and second <= 31 then return true end
    end
    if ip_addr:sub(1, 7) == '169.254' then return true end
    if ip_addr:find(':', 1, true) then return true end -- IPv6：当前库不支持，视为不可判断
    return false
end

-- ---------------------------------------------------------------------
-- 引擎钩子
-- ---------------------------------------------------------------------
-- 是否有任一站点/全局启用了地区限制（决定是否需要 IP 库）
function M.wanted(cfg)
    if not cfg then return false end
    local g = cfg.global
    if g and type(g.region) == 'table' and g.region.enabled == true then return true end
    if cfg.sites then
        for _, s in ipairs(cfg.sites) do
            if s.region_explicit and type(s.region) == 'table' and s.region.enabled == true then return true end
        end
    end
    return false
end

-- 引擎调用：地区限制功能是否可用（IP 库已加载且确有站点启用）
function M.enabled(cfg)
    if not M.wanted(cfg) then return false end
    maybe_reload()
    if not buf and not load() then return false end
    return true
end

-- 引擎调用：返回 是否放行, 归属地原始字符串, 命中的地区名
-- （白名单模式下未命中时地区名为空串，表示"所在地区不在允许名单"）
function M.check(cfg, ip_addr, site)
    local g = cfg and cfg.global
    -- 站点显式配置优先（含显式关闭），否则沿用全局
    local rc = (site and site.region_explicit and site.region) or (g and g.region)
    if type(rc) ~= 'table' or rc.enabled ~= true then return true, '', '' end
    if is_private(ip_addr) then return true, '', '' end
    local r = M.lookup(ip_addr)
    if r == '' then
        -- 查不到归属地：deny 模式放行；allow 模式按"未命中"处理（拒绝）
        if rc.mode == 'allow' then return false, '未知地区', '' end
        return true, '', ''
    end
    local p = parse_fields(r)
    local areas = rc.areas
    if type(areas) == 'table' then
        for i = 1, #areas do
            local area = areas[i]
            if M.match_area(area, p, cfg.groups) then
                if rc.mode == 'allow' then return true, r, area end
                return false, r, area
            end
        end
    end
    if rc.mode == 'allow' then return false, r, '' end
    return true, '', ''
end

-- 在 worker 初始化时挂接到引擎（worker_init.lua）
function M.install(engine)
    engine.set_region(M.enabled, M.check)
    -- 预热：配置中已启用地区限制时立即加载 IP 库，避免首个请求承担加载开销
    local ok, err = pcall(function()
        local config = require('config')
        local cfg = config.get()
        if cfg and M.wanted(cfg) then
            maybe_reload()
            load()
        end
    end)
    if not ok then ngx.log(ngx.ERR, '[gmwaf] region warmup error: ', tostring(err)) end
end

-- 状态（供调试/心跳扩展）
function M.stats()
    return { loaded = buf ~= nil, size = buf_size, load_err = load_err, lookups = lookups, lookup_err = lookup_err }
end

return M
