-- gmwaf :: events.lua  攻击事件队列、统计计数、定时刷盘与心跳
--
-- 事件由请求阶段写入共享字典队列（非阻塞），由每个 worker 的定时器抢锁后批量
-- 刷入 /www/server/gmwaf/logs/events/YYYYMMDD.jsonl，供 gmwafd 守护进程摄取。
-- 持有租约的 worker 每 2 秒写一次 /www/server/gmwaf/run/runtime.json（心跳 + 统计 + 当前封禁）。

local M = {}

local json = require('json')
local config = require('config')
local cc = require('cc')
local util = require('util')

local E = ngx.shared.waf_evt
local S = ngx.shared.waf_stat

local base = WAF_BASE or '/www/server/gmwaf'
local LOG_DIR = WAF_LOG_DIR or (base .. '/logs/events/')
local RUN_DIR = WAF_RUN_DIR or (base .. '/run/')
local t_concat = table.concat

M.VERSION = '1.7.1'
M.LOG_DIR = LOG_DIR
M.RUN_DIR = RUN_DIR

-- ---------------------------------------------------------------------
-- 统计计数
-- ---------------------------------------------------------------------
function M.stat_incr(key, n)
    if not S then return end
    S:incr('st:' .. key, n or 1, 0)
end

function M.stat_get(key)
    if not S then return 0 end
    return S:get('st:' .. key) or 0
end

-- 一次性限速键：window 秒内首次返回 true
-- 注意 ngx_lua 的 shdict:add 在键已存在时返回 false（更早的版本返回 nil），必须按真值判断，不能用 "~= nil"
function M.rate_once(key, window)
    if not S then return true end
    local ok = S:add('rt:' .. key, 1, window)
    return (ok == true)
end

-- 最近一次引擎/落盘错误：nginx 主错误日志常为 crit 级，ERR 不会落盘，因此写入共享字典
-- 并随心跳输出（runtime.json 的 last_errors），供控制台「系统设置」页展示
function M.set_last(kind, where, err)
    if not S then return end
    S:set('last:' .. kind, os.date('%Y-%m-%d %H:%M:%S') .. ' [' .. tostring(where) .. '] ' .. util.truncate(tostring(err), 200))
end

function M.last_errors()
    if not S then return { engine = '', flush = '' } end
    return { engine = S:get('last:engine') or '', flush = S:get('last:flush') or '' }
end

-- ---------------------------------------------------------------------
-- 事件入队
-- ---------------------------------------------------------------------
local last_err_ts = 0

-- ev: table（见 engine.lua）；返回是否成功入队
function M.push(ev)
    if not E then return false end
    ev.t = ev.t or util.now()
    local line = json.encode(ev)
    local llen = E:llen('q')
    -- 队列过大时丢弃"观察"类事件，保留拦截类
    if llen > 20000 and ev.action == 'observe' then
        M.stat_incr('evt_dropped')
        return false
    end
    local ok, err = E:lpush('q', line)
    if not ok then
        M.stat_incr('evt_dropped')
        if err and err:find('no memory', 1, true) then
            -- 内存不足：丢掉最旧的一条，再试一次
            E:rpop('q')
            E:lpush('q', line)
        end
        return false
    end
    return true
end

-- 引擎内部错误：计数 + 限速上报（每 worker 每 10 秒最多 1 条）
function M.report_error(where, err)
    M.stat_incr('errors')
    M.set_last('engine', where, err)
    ngx.log(ngx.ERR, '[gmwaf] ', where, ': ', tostring(err))
    local now = ngx.now()
    if now - last_err_ts > 10 then
        last_err_ts = now
        M.push({ cat = 'engine_error', action = 'error', rule = where, desc = util.truncate(tostring(err), 300), ip = '', host = '', site = '', m = '', uri = '', matched = '', ua = '', scope = '' })
    end
end

-- ---------------------------------------------------------------------
-- 定时器：刷盘
-- ---------------------------------------------------------------------
local function ensure_dir(path)
    -- 不依赖 lfs：尝试创建（已存在会失败但无害）
    os.execute('mkdir -p ' .. path .. ' 2>/dev/null')
end

-- 写入一批事件；成功返回 true，失败返回 false（调用方会把事件放回队列）
local function write_lines(lines)
    if #lines == 0 then return true end
    local day = os.date('%Y%m%d')
    local path = LOG_DIR .. day .. '.jsonl'
    local f, err = io.open(path, 'ab')
    if not f then
        ensure_dir(LOG_DIR)
        f = io.open(path, 'ab')
        if not f then
            M.stat_incr('flush_errors')
            M.set_last('flush', 'open ' .. path, err)
            if not M.rate_once('flusherr', 60) then return false end
            ngx.log(ngx.ERR, '[gmwaf] cannot open event log ', path, ': ', tostring(err), ' (dir=', LOG_DIR, ')')
            return false
        end
    end
    f:write(t_concat(lines, '\n'), '\n')
    f:close()
    M.stat_incr('evt_written', #lines)
    return true
end

local function flush_tick(premature)
    if premature then return end
    local ok, err = pcall(function()
        if not E or E:llen('q') == 0 then return end
        local LOCKS = ngx.shared.waf_lock
        if LOCKS and not LOCKS:add('lock:flush', true, 2) then return end
        local total = 0
        while total < 5000 do
            local lines, batch = {}, 0
            while batch < 1000 and total < 5000 do
                local line = E:rpop('q')
                if not line then break end
                lines[#lines + 1] = line
                batch = batch + 1
                total = total + 1
            end
            if #lines == 0 then break end
            if not write_lines(lines) then
                -- 写入失败：按原顺序放回队列头部，等待下次重试（不丢事件）
                for i = #lines, 1, -1 do E:lpush('q', lines[i]) end
                break
            end
        end
        if LOCKS then LOCKS:delete('lock:flush') end
    end)
    if not ok then M.stat_incr('flush_errors'); M.set_last('flush', 'tick', err); ngx.log(ngx.ERR, '[gmwaf] flush error: ', tostring(err)) end
    local ok2, err2 = ngx.timer.at(0.5, flush_tick)
    if not ok2 then M.set_last('engine', 'flush timer', err2); ngx.log(ngx.ERR, '[gmwaf] cannot reschedule flush timer: ', tostring(err2)) end
end

-- ---------------------------------------------------------------------
-- 定时器：心跳
-- worker 的初始化不在固定阶段进行（见 worker_init.lua），所以心跳不再固定由 worker 0 写，而是用共享字典里的
-- 租约选出一个已初始化的 worker 负责：谁先初始化谁拿到租约，每次心跳续期；负责的 worker 退出后租约到期，
-- 其它已初始化的 worker 在下一次心跳时接管。runtime.json 的内容全部来自共享字典，与由哪个 worker 写无关。
-- ---------------------------------------------------------------------
local HB_LEASE = 15 -- 秒

local function atomic_write(path, body)
    local tmp = path .. '.tmp.' .. ngx.worker.pid()
    local f = io.open(tmp, 'wb')
    if not f then
        ensure_dir(RUN_DIR)
        f = io.open(tmp, 'wb')
        if not f then return false end
    end
    f:write(body)
    f:close()
    -- 同目录 rename 原子替换
    os.rename(tmp, path)
    return true
end

local function heartbeat_owner()
    local L = ngx.shared.waf_lock
    if not L then return true end
    local pid = ngx.worker.pid()
    if L:get('hb_owner') == pid then
        L:set('hb_owner', pid, HB_LEASE)
        return true
    end
    -- add 只在键不存在（租约已过期）时成功；已存在时返回 false（更早的版本返回 nil），按真值判断
    return L:add('hb_owner', pid, HB_LEASE) and true or false
end

local function heartbeat_tick(premature)
    if premature then return end
    if heartbeat_owner() then
        local ok, err = pcall(function()
            local cfg = config.get()
            local workers = ngx.worker.count()
            -- ngx.worker.pids 在较老的 ngx_lua 里没有（0.10.13 及之前的部分版本），没有就给空表
            local pids = ngx.worker.pids and ngx.worker.pids() or {}
            local by_cat = {}
            for _, cat in ipairs({ 'sensitive', 'sqli', 'xss', 'rce', 'lfi', 'scanner', 'upload', 'custom', 'cc', 'ip_black', 'method', 'region', 'schedule', 'captcha', 'challenge' }) do
                by_cat[cat] = M.stat_get('cat:' .. cat)
            end
            local rt = {
                ts = util.now(), version = M.VERSION, workers = workers, pids = pids,
                config_loaded_at = cfg and cfg.loaded_at or 0, config_errors = cfg and cfg.errors or { 'config unavailable' },
                invalid_rules = cfg and cfg.invalid or {}, config_reload = config.reloads(), last_errors = M.last_errors(),
                stats = {
                    requests = M.stat_get('requests'), blocked = M.stat_get('blocked'), observe = M.stat_get('observe'),
                    maintain = M.stat_get('maintain'),
                    banned_hits = M.stat_get('banned_hits'), bans = M.stat_get('bans'), whitelisted = M.stat_get('whitelisted'),
                    errors = M.stat_get('errors'), evt_dropped = M.stat_get('evt_dropped'), flush_errors = M.stat_get('flush_errors'),
                    evt_written = M.stat_get('evt_written'), evt_queue = E and E:llen('q') or -1,
                    by_cat = by_cat,
                },
                bans = cc.list_bans(),
                lua = jit and jit.version or _VERSION, ngx_lua_version = ngx.config.ngx_lua_version,
            }
            atomic_write(RUN_DIR .. 'runtime.json', json.encode(rt))
        end)
        if not ok then M.set_last('engine', 'heartbeat', err); ngx.log(ngx.ERR, '[gmwaf] heartbeat error: ', tostring(err)) end
    end
    local ok2, err2 = ngx.timer.at(2, heartbeat_tick)
    if not ok2 then M.set_last('engine', 'heartbeat timer', err2); ngx.log(ngx.ERR, '[gmwaf] cannot reschedule heartbeat timer: ', tostring(err2)) end
end

-- 在该 worker 的首个请求到达时调用（worker_init.lua）
function M.start()
    ensure_dir(LOG_DIR)
    ensure_dir(RUN_DIR)
    -- 首次加载配置，暴露错误
    local cfg, err = config.get()
    if not cfg then
        ngx.log(ngx.ERR, '[gmwaf] config load failed: ', tostring(err))
    end
    local ok, err = ngx.timer.at(0.5, flush_tick)
    if not ok then ngx.log(ngx.ERR, '[gmwaf] cannot create flush timer: ', tostring(err)) end
    -- 心跳：每个已初始化的 worker 都起定时器，由租约决定由谁写（见 heartbeat_owner）
    local ok2, err2 = ngx.timer.at(1, heartbeat_tick)
    if not ok2 then ngx.log(ngx.ERR, '[gmwaf] cannot create heartbeat timer: ', tostring(err2)) end
end

return M
