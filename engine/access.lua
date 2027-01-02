-- gmwaf :: access.lua  (nginx access_by_lua_file，作为普通脚本在每个请求执行)
--
-- 引擎加载失败时放行（fail-open），最多每 5 秒重试一次加载，避免每个请求都重复解析文件。
-- 模块引用缓存在 worker 私有的 package.loaded 表中（每个 worker 有独立 Lua VM；不写全局变量以避免 nginx 告警）
-- worker 初始化（事件刷盘与心跳定时器、地区限制模块、规则预热）不放在 init_worker 阶段，而是在该 worker 的
-- 首个请求到达时在这里执行一次：部分 Nginx 编译版本在 init_worker 阶段执行任何 Lua 都会让 worker 段错误，
-- 请求阶段则正常（见 worker_init.lua）。

local function handle(st)
    -- 本 worker 的首个请求：先完成初始化（失败只记录日志，不影响放行 / 拦截）
    if not st.inited then
        st.inited = true
        local ok, mod = pcall(require, 'worker_init')
        if ok and type(mod) == 'table' and type(mod.run) == 'function' then
            local ok2, err = pcall(mod.run)
            if not ok2 then ngx.log(ngx.ERR, '[gmwaf] worker init error: ', tostring(err)) end
        else
            ngx.log(ngx.ERR, '[gmwaf] worker init not loaded: ', tostring(mod))
        end
    end
    st.engine.handle()
end

local st = package.loaded['__waf_access_state']
if not st then
    st = { engine = nil, load_err = nil, next_try = 0, inited = false }
    package.loaded['__waf_access_state'] = st
    local ok, mod = pcall(require, 'engine')
    if ok and type(mod) == 'table' then st.engine = mod else st.load_err = tostring(mod) end
end

if st.engine then
    handle(st)
    return
end

local now = ngx.now()
if now >= st.next_try then
    st.next_try = now + 5
    ngx.log(ngx.ERR, '[gmwaf] engine not loaded: ', st.load_err or 'unknown')
    package.loaded['engine'] = nil
    local ok2, mod = pcall(require, 'engine')
    if ok2 and type(mod) == 'table' then
        st.engine = mod
        st.load_err = nil
        handle(st)
    else
        st.load_err = tostring(mod)
        package.loaded['engine'] = nil
    end
end
