-- gmwaf :: access.lua  (nginx access_by_lua_file，作为普通脚本在每个请求执行)
--
-- 引擎加载失败时放行（fail-open），最多每 5 秒重试一次加载，避免每个请求都重复解析文件。
-- 模块引用缓存在 worker 私有的 package.loaded 表中（每个 worker 有独立 Lua VM；不写全局变量以避免 nginx 告警）

local st = package.loaded['__waf_access_state']
if not st then
    st = { engine = nil, load_err = nil, next_try = 0 }
    package.loaded['__waf_access_state'] = st
    local ok, mod = pcall(require, 'engine')
    if ok and type(mod) == 'table' then st.engine = mod else st.load_err = tostring(mod) end
end

if st.engine then
    st.engine.handle()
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
        st.engine.handle()
    else
        st.load_err = tostring(mod)
        package.loaded['engine'] = nil
    end
end
