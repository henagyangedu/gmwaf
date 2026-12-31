-- gmwaf :: schedule.lua  开放时间计划：按小时的周网格 + 法定节假日日历 + 例外 IP
--
-- 一份计划（plan）由配置里的 schedule 对象构建（全局 global.schedule，或站点单独设置 site.schedule）：
--   week       7 行 × 24 列的 0/1 字符串，下标 1 = 周一，每列 1 小时，'1' 表示该小时开放
--   tz_offset  时区偏移（分钟，北京时间 480）。所有"几点几分"都按这个时区计算，与服务器系统时区无关
--   holidays   enabled 是否启用内置日历；follow_makeup 调休上班日是否按工作日开放；
--              closed / open 自定义关闭 / 开放日期；overrides 对单日的指定（work 按工作日 / closed 关闭）
--   notice     非开放时间提示页文案
--   exempt     例外 IP / 网段（带到期时间），只跳过开放时间检查
--
-- 某一天的处理顺序：单日指定 → 自定义关闭 → 自定义开放 → 法定节假日（关闭）→ 调休上班日 → 按星期取网格行
-- "工作日共同时段" = 周一到周五都开放的小时；没有共同时段时取周一。调休上班日与自定义开放日都按它执行，
-- 因此永远不会比正常工作日开得更长。
--
-- 纯 Lua 实现，不依赖系统时区（日期换算用整数天数的算术），便于单测与 nginx 多时区环境。

local M = {}

local json = require('json')
local ip = require('ip')

local floor, tonumber = math.floor, tonumber
local s_sub, s_find, s_format, s_rep, s_gsub = string.sub, string.find, string.format, string.rep, string.gsub
local t_concat = table.concat

local DAY_NAMES = { '周一', '周二', '周三', '周四', '周五', '周六', '周日' }
M.DAY_NAMES = DAY_NAMES
M.DEFAULT_TZ = 480
local ZERO = s_rep('0', 24)
local LOOKAHEAD_DAYS = 400 -- "下次开放"最多往后找的天数
local EMPTY_CAL = { closed = {}, work = {}, years = {}, updated = '' }
local EMPTY_M = ip.build_matcher({})
M.empty_matcher = EMPTY_M

-- ---------------------------------------------------------------------
-- 日期换算（Howard Hinnant 的 days_from_civil / civil_from_days，1970-01-01 = 第 0 天）
-- ---------------------------------------------------------------------
local function days_from_civil(y, m, d)
    if m <= 2 then y = y - 1; m = m + 12 end
    local era = floor(y / 400)
    local yoe = y - era * 400
    local doy = floor((153 * (m - 3) + 2) / 5) + d - 1
    local doe = yoe * 365 + floor(yoe / 4) - floor(yoe / 100) + doy
    return era * 146097 + doe - 719468
end
M.days_from_civil = days_from_civil

local function civil_from_days(z)
    z = z + 719468
    local era = floor(z / 146097)
    local doe = z - era * 146097
    local yoe = floor((doe - floor(doe / 1460) + floor(doe / 36524) - floor(doe / 146096)) / 365)
    local y = yoe + era * 400
    local doy = doe - (365 * yoe + floor(yoe / 4) - floor(yoe / 100))
    local mp = floor((5 * doy + 2) / 153)
    local d = doy - floor((153 * mp + 2) / 5) + 1
    local m = mp + (mp < 10 and 3 or -9)
    return y + (m <= 2 and 1 or 0), m, d
end

-- 解析 "YYYY-MM-DD"，返回 y, m, d（不合法返回 nil）
local function parse_date(s)
    if type(s) ~= 'string' then return nil end
    local y, m, d = s:match('^(%d%d%d%d)%-(%d%d)%-(%d%d)$')
    if not y then return nil end
    y, m, d = tonumber(y), tonumber(m), tonumber(d)
    if not (m >= 1 and m <= 12 and d >= 1 and d <= 31) then return nil end
    local md = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }
    if (y % 4 == 0 and y % 100 ~= 0) or y % 400 == 0 then md[2] = 29 end
    if d > md[m] then return nil end
    return y, m, d
end
M.parse_date = parse_date

local function date_str(days)
    local y, m, d = civil_from_days(days)
    return s_format('%04d-%02d-%02d', y, m, d)
end
M.date_str = date_str

-- 星期：1 = 周一 … 7 = 周日（1970-01-01 是周四）
local function wday_of(days) return (days + 3) % 7 + 1 end
M.wday_of = wday_of

-- 时间戳 → 计划时区下的 (天数, 当天秒数)
local function split(ts, tz)
    local l = ts + tz * 60
    local days = floor(l / 86400)
    return days, l - days * 86400
end
M.split = split

-- ---------------------------------------------------------------------
-- 法定节假日日历（rules/holidays.json）
-- ---------------------------------------------------------------------
-- 文件缺失或损坏时返回空日历：只影响节假日判断，周网格照常生效
function M.load_calendar(path)
    local cal = { closed = {}, work = {}, years = {}, updated = '' }
    local f = type(path) == 'string' and io.open(path, 'rb') or nil
    if not f then return cal end
    local body = f:read('*a')
    f:close()
    local doc = json.decode(body)
    if type(doc) ~= 'table' or type(doc.years) ~= 'table' then return cal end
    cal.updated = type(doc.updated) == 'string' and doc.updated or ''
    for y, info in pairs(doc.years) do
        local yn = tonumber(y)
        if yn and type(info) == 'table' then
            if cal.years[yn] == nil then cal.years[yn] = 0 end
            if type(info.holidays) == 'table' then
                for _, h in ipairs(info.holidays) do
                    if type(h) == 'table' then
                        local y1, m1, d1 = parse_date(h.from)
                        local y2, m2, d2 = parse_date(h.to or h.from)
                        if y1 and y2 then
                            local a, b = days_from_civil(y1, m1, d1), days_from_civil(y2, m2, d2)
                            -- 单个假期最长 59 天，防止误写区间把整年标成假日
                            if b >= a and b - a < 60 then
                                local name = type(h.name) == 'string' and h.name or ''
                                for x = a, b do
                                    cal.closed[date_str(x)] = name
                                    cal.years[yn] = cal.years[yn] + 1
                                end
                            end
                        end
                    end
                end
            end
            if type(info.workdays) == 'table' then
                for _, ds in ipairs(info.workdays) do
                    if parse_date(ds) then cal.work[ds] = true end
                end
            end
        end
    end
    return cal
end

-- ---------------------------------------------------------------------
-- 构建计划
-- ---------------------------------------------------------------------
local function to_set(list)
    local s = {}
    if type(list) == 'table' then
        for _, v in ipairs(list) do if type(v) == 'string' then s[v] = true end end
    end
    return s
end

local function norm_notice(t)
    local out = { title = '', subtitle = '', contact = '', html = '' }
    if type(t) == 'table' then
        for k in pairs(out) do if type(t[k]) == 'string' then out[k] = t[k] end end
    end
    -- 文本字段里的控制字符换成空格（自定义 HTML 原样保留）
    for _, k in ipairs({ 'title', 'subtitle', 'contact' }) do out[k] = s_gsub(out[k], '[%c]', ' ') end
    return out
end

local function normalize_week(raw)
    local week = {}
    for i = 1, 7 do
        local row = type(raw) == 'table' and type(raw[i]) == 'string' and raw[i] or ''
        row = s_gsub(row, '[^01]', '0')
        if #row < 24 then row = row .. s_rep('0', 24 - #row) end
        week[i] = s_sub(row, 1, 24)
    end
    return week
end
M.normalize_week = normalize_week

-- 一行里连续为 1 的小时段："08:00-12:00、14:00-18:00"；全天关闭返回 ''
function M.ranges(row)
    local out, h = {}, 1
    while h <= 24 do
        if s_sub(row, h, h) == '1' then
            local e = h
            while e < 24 and s_sub(row, e + 1, e + 1) == '1' do e = e + 1 end
            out[#out + 1] = s_format('%02d:00-%02d:00', h - 1, e)
            h = e + 1
        else
            h = h + 1
        end
    end
    return t_concat(out, '、')
end

-- 开放时间说明："周一至周五 08:00-20:00；周六 不开放；周日 不开放（法定节假日不开放）"
function M.describe(plan)
    local parts, d = {}, 1
    while d <= 7 do
        local row = plan.week[d]
        local e = d
        while e < 7 and plan.week[e + 1] == row do e = e + 1 end
        local name = (d == e) and DAY_NAMES[d] or (DAY_NAMES[d] .. '至' .. DAY_NAMES[e])
        local ranges = M.ranges(row)
        parts[#parts + 1] = name .. ' ' .. (ranges ~= '' and ranges or '不开放')
        d = e + 1
    end
    local text = t_concat(parts, '；')
    if plan.hol_enabled then text = text .. '（法定节假日不开放）' end
    return text
end

-- raw：配置里的 schedule 对象；cal：load_calendar 的结果。返回可直接用于判断的计划表
function M.build(raw, cal)
    raw = type(raw) == 'table' and raw or {}
    local tz = tonumber(raw.tz_offset)
    if not tz or tz < -720 or tz > 840 then tz = M.DEFAULT_TZ end
    local week = normalize_week(raw.week)
    -- 工作日共同时段；为空时退回周一
    local common = {}
    for h = 1, 24 do
        local open = true
        for d = 1, 5 do
            if s_sub(week[d], h, h) ~= '1' then open = false; break end
        end
        common[h] = open and '1' or '0'
    end
    common = t_concat(common)
    if common == ZERO then common = week[1] end
    local h = type(raw.holidays) == 'table' and raw.holidays or {}
    local overrides = {}
    if type(h.overrides) == 'table' then
        for ds, v in pairs(h.overrides) do
            if parse_date(ds) and (v == 'work' or v == 'closed') then overrides[ds] = v end
        end
    end
    local plan = {
        enabled = raw.enabled == true,
        tz = tz, week = week, common = common,
        hol_enabled = h.enabled ~= false,
        follow = h.follow_makeup ~= false,
        closed = to_set(h.closed), open = to_set(h.open), overrides = overrides,
        notice = norm_notice(raw.notice),
        exempt_m = type(raw.exempt) == 'table' and ip.build_matcher(raw.exempt) or EMPTY_M,
        cal = cal or EMPTY_CAL,
    }
    plan.any_open = false
    for i = 1, 7 do
        if s_find(week[i], '1', 1, true) then plan.any_open = true; break end
    end
    plan.hours_text = M.describe(plan)
    return plan
end

-- ---------------------------------------------------------------------
-- 判断
-- ---------------------------------------------------------------------
-- 某一天的类型与所用网格行。返回 kind, row（nil = 全天关闭）, date, wday
--   kind: normal 按星期 / holiday 法定节假日 / work 调休上班日或指定为工作日 / closed 指定关闭或自定义关闭日期 / open 自定义开放日期
function M.day(plan, days)
    local ds = date_str(days)
    local wday = wday_of(days)
    local ov = plan.overrides[ds]
    if ov == 'closed' then return 'closed', nil, ds, wday end
    if ov == 'work' then return 'work', plan.common, ds, wday end
    if plan.closed[ds] then return 'closed', nil, ds, wday end
    if plan.open[ds] then return 'open', plan.common, ds, wday end
    local cal = plan.cal
    if plan.hol_enabled and cal then
        if cal.closed[ds] then return 'holiday', nil, ds, wday end
        if plan.follow and cal.work[ds] then return 'work', plan.common, ds, wday end
    end
    return 'normal', plan.week[wday], ds, wday
end

-- ts（Unix 时间戳）是否处于开放时间
function M.is_open(plan, ts)
    if not plan.any_open then return false end
    local days, sod = split(ts, plan.tz)
    local _, row = M.day(plan, days)
    if not row then return false end
    local hour = floor(sod / 3600) + 1
    return s_sub(row, hour, hour) == '1'
end

-- 下次开放的 Unix 时间戳；找不到（计划里没有任何开放时间）返回 nil。结果按小时缓存
function M.next_open(plan, ts)
    if not plan.any_open then return nil end
    local days, sod = split(ts, plan.tz)
    local hour = floor(sod / 3600)
    local key = days * 24 + hour
    local c = plan._next
    if c and c.key == key then return c.val end
    local found
    for k = 0, LOOKAHEAD_DAYS do
        local _, row = M.day(plan, days + k)
        if row then
            local h = s_find(row, '1', (k == 0) and (hour + 2) or 1, true)
            if h then
                found = (days + k) * 86400 + (h - 1) * 3600 - plan.tz * 60
                break
            end
        end
    end
    plan._next = { key = key, val = found }
    return found
end

-- 是否为例外 IP（只跳过开放时间检查）。ip_num / ip_bin 二选一
function M.is_exempt(plan, ip_num, ip_bin, now)
    local m = plan.exempt_m
    if not m or m.count == 0 then return false end
    return ip.match(m, ip_num, ip_bin, now) ~= nil
end

-- ---------------------------------------------------------------------
-- 显示
-- ---------------------------------------------------------------------
-- 时间戳 → 计划时区下的 "YYYY-MM-DD HH:MM"
function M.fmt(ts, tz)
    local days, sod = split(ts, tz)
    return date_str(days) .. ' ' .. s_format('%02d:%02d', floor(sod / 3600), floor((sod % 3600) / 60))
end

-- 下次开放的说明："2027-01-04（周一）08:00"；没有则返回 ''
function M.fmt_next(plan, ts)
    if not ts then return '' end
    local days, sod = split(ts, plan.tz)
    return date_str(days) .. '（' .. DAY_NAMES[wday_of(days)] .. '）' .. s_format('%02d:%02d', floor(sod / 3600), floor((sod % 3600) / 60))
end

return M
