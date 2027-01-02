-- gmwaf :: rules.lua  规则集加载/校验/匹配
--
-- 规则文件格式（rules/<category>.json）：
-- {
--   "category": "sqli", "title": "SQL注入",
--   "prefilter": "union|select|...",          -- 可选：先做的廉价预过滤（i+j）
--   "scopes": ["url","args","body","cookie"], -- 可选：本分类默认检测位置
--   "rules": [ {"id":"sqli-001","pattern":"...","level":1,"desc":"...","scopes":["url"]}, ... ]
-- }
-- level: 1=高置信度  2=中等  3=激进；站点防御等级 >= level 时才生效。

local M = {}

local json = require('json')
local ngx_re_match = ngx.re.match

local ALL_SCOPES = { url = true, args = true, body = true, cookie = true, ua = true, header = true }

local function to_set(arr, default)
    local s = {}
    if type(arr) == 'table' and #arr > 0 then
        for _, v in ipairs(arr) do if ALL_SCOPES[v] then s[v] = true end end
    elseif default then
        for k in pairs(default) do s[k] = true end
    end
    return s
end

-- 校验正则是否可编译（返回 nil 或错误信息）
function M.validate_pattern(pat)
    if type(pat) ~= 'string' or pat == '' then return 'empty pattern' end
    if #pat > 2000 then return 'pattern too long' end
    local _, err = ngx_re_match('x', pat, 'ijo')
    if err then return err end
    return nil
end

-- 编译一个分类规则文件，返回 compiled = { category=, title=, prefilter=, prefilter_err=, scopes=, rules=, invalid= }
function M.compile(doc, category)
    local c = { category = category, title = category, rules = {}, invalid = {}, count = 0 }
    if type(doc) ~= 'table' then c.invalid[#c.invalid + 1] = { id = '?', err = 'not an object' }; return c end
    c.title = doc.title or category
    c.default_scopes = to_set(doc.scopes, ALL_SCOPES)
    if doc.prefilter and doc.prefilter ~= '' then
        local err = M.validate_pattern(doc.prefilter)
        if err then c.prefilter_err = err else c.prefilter = doc.prefilter end
    end
    local list = doc.rules
    if type(list) ~= 'table' then return c end
    for _, r in ipairs(list) do
        if type(r) == 'table' then
            local id = r.id or (category .. '-' .. tostring(c.count + 1))
            if r.enabled == false then
                -- 保留但标记为禁用（便于控制台展示）
                c.rules[#c.rules + 1] = { id = id, pat = r.pattern, level = r.level or 1, desc = r.desc or '', scopes = to_set(r.scopes, c.default_scopes), disabled = true, category = category }
            else
                local err = M.validate_pattern(r.pattern)
                if err then
                    c.invalid[#c.invalid + 1] = { id = id, err = err, pattern = r.pattern }
                else
                    c.rules[#c.rules + 1] = { id = id, pat = r.pattern, level = r.level or 1, desc = r.desc or '', scopes = to_set(r.scopes, c.default_scopes), category = category }
                end
            end
        end
    end
    c.count = #c.rules
    -- 汇总本分类实际出现过的 scope，便于调用方跳过无规则的草垛
    local present = {}
    for i = 1, #c.rules do for s in pairs(c.rules[i].scopes) do present[s] = true end end
    c.scopes_present = present
    -- 预过滤不可用时退化为无预过滤（仍正确，只是慢一点）
    return c
end

-- 在 haystack 上匹配某分类（仅规则 level <= max_level 且 scope 命中）。
-- 返回 rule, matched_text
function M.match(c, scope, haystack, max_level)
    if not c or c.count == 0 or not haystack or haystack == '' then return nil end
    if not c.scopes_present[scope] then return nil end
    if c.prefilter and not ngx_re_match(haystack, c.prefilter, 'ijo') then return nil end
    local rules = c.rules
    for i = 1, #rules do
        local r = rules[i]
        if not r.disabled and r.scopes[scope] and r.level <= max_level then
            local m, err = ngx_re_match(haystack, r.pat, 'ijo')
            if m then
                local matched = m[0]
                if not matched then
                    -- 仅命名捕获的情况：取第一个捕获
                    for k, v in pairs(m) do if type(k) == 'number' then matched = v; break end end
                end
                return r, matched or ''
            end
        end
    end
    return nil
end

-- 匹配自定义规则列表（每条带 scope / pattern / action）
function M.match_custom(rules, scope, haystack)
    if not rules or #rules == 0 or not haystack or haystack == '' then return nil end
    for i = 1, #rules do
        local r = rules[i]
        if r.enabled ~= false and r.scope == scope then
            local m = ngx_re_match(haystack, r.pat, 'ijo')
            if m then return r, m[0] or '' end
        end
    end
    return nil
end

-- 应用用户对内置规则的改动（覆盖层，见 config.lua）。规则文件本身保持出厂内容，升级 / 在线更新时整体替换。
--   oc.disabled = { id, ... }                      停用的内置规则
--   oc.edits   = { [id] = { pattern=, level=, desc=, scopes=, enabled= } }   修改内置规则
--   oc.extra   = { { id=, pattern=, level=, desc=, scopes=, enabled= }, ... } 在本分类下新增的规则
-- 返回本次发现的无用项（覆盖层里的正则无法编译时：保留原规则并报告，不影响其余规则）
function M.apply_overlay(c, oc)
    local bad = {}
    if not c or type(oc) ~= 'table' then return bad end
    local byid = {}
    for i = 1, #c.rules do
        local r = c.rules[i]
        byid[r.id] = r
        if type(oc.disabled) == 'table' then
            for _, id in ipairs(oc.disabled) do if id == r.id then r.disabled = true end end
        end
    end
    if type(oc.edits) == 'table' then
        for id, e in pairs(oc.edits) do
            local r = byid[id]
            if r and type(e) == 'table' then
                if type(e.pattern) == 'string' and e.pattern ~= '' and e.pattern ~= r.pat then
                    local err = M.validate_pattern(e.pattern)
                    if err then bad[#bad + 1] = { id = id, err = err, pattern = e.pattern } else r.pat = e.pattern end
                end
                if type(e.level) == 'number' then
                    if e.level < 1 then r.level = 1 elseif e.level > 3 then r.level = 3 else r.level = e.level end
                end
                if type(e.desc) == 'string' then r.desc = e.desc end
                if type(e.scopes) == 'table' and #e.scopes > 0 then r.scopes = to_set(e.scopes, c.default_scopes) end
                if e.enabled == false then r.disabled = true end
            end
        end
    end
    if type(oc.extra) == 'table' then
        for _, e in ipairs(oc.extra) do
            if type(e) == 'table' and type(e.id) == 'string' and e.id ~= '' and not byid[e.id] then
                local err = M.validate_pattern(e.pattern)
                if err then
                    bad[#bad + 1] = { id = e.id, err = err, pattern = e.pattern }
                else
                    local level = type(e.level) == 'number' and e.level or 1
                    if level < 1 or level > 3 then level = 1 end
                    c.rules[#c.rules + 1] = { id = e.id, pat = e.pattern, level = level, desc = e.desc or '', scopes = to_set(e.scopes, c.default_scopes),
                        category = c.category, extra = true, disabled = e.enabled == false }
                end
            end
        end
    end
    c.count = #c.rules
    local present = {}
    for i = 1, #c.rules do for s in pairs(c.rules[i].scopes) do present[s] = true end end
    c.scopes_present = present
    return bad
end

return M
