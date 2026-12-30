-- gmwaf :: init.lua  (nginx init_by_lua_file，master 进程中执行一次)
--
-- 这里只设置模块搜索路径并预加载"纯"模块（不触碰 ngx.shared / ngx.now，
-- 因为 init 阶段共享字典尚不可用，且在这里 require 过的模块会被 fork 到所有 worker）。

WAF_BASE = WAF_BASE or '/www/server/gmwaf'
-- 可选覆盖（主要用于冒烟测试的独立实例，避免把测试事件写进正式日志）
WAF_LOG_DIR = os.getenv('GMWAF_LOG_DIR') or nil
WAF_RUN_DIR = os.getenv('GMWAF_RUN_DIR') or nil

local lib = WAF_BASE .. '/engine/lib/?.lua;' .. WAF_BASE .. '/engine/vendor/?.lua;'
package.path = lib .. package.path

local ok, err = pcall(function()
    require('json')
    require('util')
    require('ip')
end)
if not ok then
    error('[gmwaf] init failed: ' .. tostring(err))
end
