-- gmwaf :: worker_init.lua  每个 worker 的初始化，在该 worker 的第一个请求到达时执行（见 access.lua）
--
-- 不使用 nginx 的 init_worker_by_lua 钩子：部分宝塔 Nginx 的编译版本（nginx 1.22 + LuaJIT 2.0.4，2024 年的编译脚本）
-- 在 init_worker 阶段执行任何 Lua 代码都会让 worker 段错误退出（与代码内容无关，一行 ngx.log 也一样），
-- 而请求阶段的 Lua、共享字典和定时器都正常。改为首个请求时惰性初始化：
--   - 没有流量的 worker 不初始化，也就没有事件需要刷盘；
--   - 心跳不再固定由 worker 0 写，而是由先初始化的 worker 持有共享字典里的租约来写（见 events.lua）。

local M = {}

-- 每个 worker 只执行一次（init_worker 钩子与 access.lua 的惰性初始化可能先后各调用一次）
function M.run()
    if M.done then return end
    M.done = true
    math.randomseed(math.floor(ngx.now() * 1e6) + ngx.worker.pid())
    local events = require('events')
    events.start()
    -- 可选模块：地区限制（文件存在才加载）
    local base = WAF_BASE or '/www/server/gmwaf'
    local f = io.open(base .. '/engine/lib/region.lua', 'rb')
    if f then
        f:close()
        local engine = require('engine')
        local region = require('region')
        region.install(engine)
    end
    -- 预热规则引擎（编译正则），避免首个请求承担加载开销
    require('engine')
end

return M
