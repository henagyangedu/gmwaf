-- gmwaf :: init.lua  (nginx init_by_lua_file，master 进程中执行一次)
--
-- 这里只设置模块搜索路径并预加载"纯"模块（不触碰 ngx.shared / ngx.now，
-- 因为 init 阶段共享字典尚不可用，且在这里 require 过的模块会被 fork 到所有 worker）。

-- 安装目录按本文件的实际路径推导（nginx.conf 里写的是绝对路径），沙箱 / 预检的临时实例因此加载自己的模块；
-- 外部先设置 WAF_BASE（冒烟测试的独立实例）时优先用它
if not WAF_BASE then
    local base = debug.getinfo(1, 'S').source:match('^@(.*)/engine/init%.lua$')
    WAF_BASE = (base and base ~= '') and base or '/www/server/gmwaf'
end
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
