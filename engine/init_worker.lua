-- gmwaf :: init_worker.lua  兼容入口（nginx init_worker_by_lua_file）
--
-- 1.7.1 起 worker 初始化改在该 worker 的首个请求到达时进行（engine/lib/worker_init.lua，由 access.lua 调用），
-- nginx 配置片段里不再有 init_worker_by_lua_file。旧配置还引用本文件时（例如升级脚本修补 nginx.conf 之前）
-- 在这里做同样的事；worker_init.lua 保证每个 worker 只执行一次，所以两种方式并存也安全。

local ok, err = pcall(function()
    require('worker_init').run()
end)
if not ok then
    ngx.log(ngx.ERR, '[gmwaf] init_worker error: ', tostring(err))
end
