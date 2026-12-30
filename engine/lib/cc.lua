-- gmwaf :: cc.lua  CC 计数、临时封禁、自动封禁（基于 lua_shared_dict waf_cc）
--
-- 共享字典键约定：
--   ban:<ip>            临时封禁，值为 JSON 串 {"r":原因,"s":站点,"e":到期时间}，TTL = 封禁时长
--   cc:<site>:<ip>      当前窗口内请求计数
--   cct:<site>:<ip>     当前窗口起始时间（ngx.now()）
--   atk:<ip>            攻击命中计数（自动封禁用）
--   atkt:<ip>           攻击计数窗口起始时间
--   idx:ban             封禁索引（JSON 数组，供心跳导出"当前封禁列表"）
--   lock:idx            更新封禁索引的互斥锁
--   pass:<ip>           人机验证通过标记（TTL）
--   chal:<nonce>        挑战票据（TTL）

local M = {}

local json = require('json')
local s_sub, s_format, s_gsub = string.sub, string.format, string.gsub

local D = ngx.shared.waf_cc
local LOCKS = ngx.shared.waf_lock

local function dict_get(key) return D and D:get(key) end

-- ---------------------------------------------------------------------
-- 跨 worker 互斥锁（简单自旋，超时返回 false）
-- ---------------------------------------------------------------------
local function acquire_lock(name, ttl, timeout)
    if not LOCKS then return false end
    local deadline = ngx.now() + (timeout or 0.05)
    while ngx.now() < deadline do
        local ok = LOCKS:add(name, true, ttl or 1)
        if ok then return true end
        ngx.sleep(0.002)
    end
    return false
end

local function release_lock(name)
    if LOCKS then LOCKS:delete(name) end
end

-- ---------------------------------------------------------------------
-- 封禁索引（用于心跳导出）
-- ---------------------------------------------------------------------
local function idx_update(fn)
    if not D then return end
    local locked = acquire_lock('lock:idx', 2, 0.05)
    local arr = {}
    local raw = D:get('idx:ban')
    if raw then
        local ok, decoded = pcall(json.decode, raw)
        if ok and type(decoded) == 'table' then arr = decoded end
    end
    arr = fn(arr) or arr
    -- 剪枝：去掉已过期的条目
    local now = ngx.now()
    local out = {}
    for i = 1, #arr do
        if (arr[i].e or 0) > now then out[#out + 1] = arr[i] end
    end
    D:set('idx:ban', json.encode(out))
    if locked then release_lock('lock:idx') end
end

-- 读取当前封禁列表（心跳用）：{ {ip=, r=, s=, e=} }
function M.list_bans()
    if not D then return {} end
    local raw = D:get('idx:ban')
    if not raw then return {} end
    local ok, decoded = pcall(json.decode, raw)
    if not ok or type(decoded) ~= 'table' then return {} end
    local now, out = ngx.now(), {}
    for i = 1, #decoded do
        if (decoded[i].e or 0) > now then out[#out + 1] = decoded[i] end
    end
    return out
end

-- ---------------------------------------------------------------------
-- 封禁 / 解封
-- ---------------------------------------------------------------------
-- reason: 'cc' | 'auto' | 'manual' ；返回 false 表示已被封禁
function M.ban(ip, reason, site, seconds)
    if not D then return false end
    local key = 'ban:' .. ip
    if D:get(key) then return false end
    seconds = tonumber(seconds) or 300
    if seconds < 1 then seconds = 1 end
    local exp = math.floor(ngx.now() + seconds + 0.5)
    local rec = { r = reason or 'auto', s = site or '*', e = exp }
    local ok = D:set(key, json.encode(rec), seconds)
    if not ok then return false end
    idx_update(function(arr)
        for i = 1, #arr do
            if arr[i].ip == ip then table.remove(arr, i); break end
        end
        arr[#arr + 1] = { ip = ip, r = rec.r, s = rec.s, e = exp }
        return arr
    end)
    return true
end

function M.unban(ip)
    if not D then return false end
    D:delete('ban:' .. ip)
    idx_update(function(arr)
        for i = 1, #arr do
            if arr[i].ip == ip then table.remove(arr, i); break end
        end
        return arr
    end)
    return true
end

function M.unban_all()
    if not D then return 0 end
    local list = M.list_bans()
    for i = 1, #list do M.unban(list[i].ip) end
    D:set('idx:ban', '[]')
    return #list
end

-- 是否被封禁；返回 ban 记录或 nil
function M.is_banned(ip)
    local raw = dict_get('ban:' .. ip)
    if not raw then return nil end
    local ok, rec = pcall(json.decode, raw)
    if ok and type(rec) == 'table' then return rec end
    return { r = 'auto', s = '*', e = math.floor(ngx.now()) }
end

-- ---------------------------------------------------------------------
-- CC 计数。返回 over_limit(bool), count
-- ---------------------------------------------------------------------
function M.cc_hit(ip, site_key, cycle, threshold)
    if not D then return false, 0 end
    local t_key = 'cct:' .. site_key .. ':' .. ip
    local c_key = 'cc:' .. site_key .. ':' .. ip
    local now = ngx.now()
    local st = D:get(t_key)
    if not st or (now - st) > cycle then
        -- 计数键只需存活到本窗口结束（st + cycle）。不要用 shdict:expire 续期：该方法只有 resty.core 提供，
        -- 在没有 resty.core 的旧版 ngx_lua 上运行会报错，引擎只用两种实现都有的一致接口
        local ttl = cycle + 1
        D:set(t_key, now, ttl)
        D:set(c_key, 1, ttl)
        return false, 1
    end
    local newval, err = D:incr(c_key, 1, 0)
    if not newval then return false, 0 end
    return newval > threshold, newval
end

function M.cc_reset(ip, site_key)
    if not D then return end
    D:delete('cct:' .. site_key .. ':' .. ip)
    D:delete('cc:' .. site_key .. ':' .. ip)
end

-- ---------------------------------------------------------------------
-- 自动封禁：攻击命中计数达到阈值则封禁。返回 banned(bool)
-- ---------------------------------------------------------------------
function M.attack_hit(ip, site_key, threshold, window, ban_time)
    if not D then return false end
    local t_key = 'atkt:' .. ip
    local c_key = 'atk:' .. ip
    local now = ngx.now()
    local st = D:get(t_key)
    if not st or (now - st) > window then
        D:set(t_key, now, window * 2 + ban_time + 1)
        D:set(c_key, 1, window * 2 + ban_time + 1)
        return false
    end
    local newval = D:incr(c_key, 1, 0)
    if not newval then return false end
    if newval >= threshold then
        -- 封禁后清零，解封后重新计数
        D:delete(t_key); D:delete(c_key)
        M.ban(ip, 'auto', site_key, ban_time)
        return true
    end
    return false
end

-- ---------------------------------------------------------------------
-- 人机验证状态
-- ---------------------------------------------------------------------
function M.set_pass(ip, ttl)
    if not D then return end
    D:set('pass:' .. ip, math.floor(ngx.now()), ttl or 1800)
end

function M.has_pass(ip)
    local v = dict_get('pass:' .. ip)
    return v ~= nil
end

function M.clear_pass(ip)
    if D then D:delete('pass:' .. ip) end
end

function M.set_challenge(nonce, ttl, value)
    if not D then return end
    D:set('chal:' .. nonce, value or 1, ttl or 120)
end

function M.get_challenge(nonce)
    return dict_get('chal:' .. nonce)
end

function M.delete_challenge(nonce)
    if D then D:delete('chal:' .. nonce) end
end

return M
