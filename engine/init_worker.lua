-- gmwaf :: init_worker.lua  (nginx init_worker_by_lua_file，每个 worker 启动时执行)

local ok, err = pcall(function()
    math.randomseed(math.floor(ngx.now() * 1e6) + ngx.worker.pid())
    local events = require('events')
    events.start()
    -- 可选模块：地区限制（文件存在才加载）
    local base = WAF_BASE or '/www/server/gmwaf'
    local has_region = false
    local f = io.open(base .. '/engine/lib/region.lua', 'rb')
    if f then f:close(); has_region = true end
    if has_region then
        local engine = require('engine')
        local region = require('region')
        region.install(engine)
    end
    -- 预热规则引擎（编译正则），避免首个请求承担加载开销
    require('engine')
end)
if not ok then
    ngx.log(ngx.ERR, '[gmwaf] init_worker error: ', tostring(err))
end
