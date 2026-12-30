-- gmwaf :: captcha.lua  纯 Lua 验证码图片生成（无压缩 BMP，浏览器可直接显示）
--
-- 不依赖任何外部库（本机 nginx 没有 cjson / resty.sha* 等），用 5x7 位图字体放大绘制 4 位数字，
-- 叠加噪点与随机色，输出 24 位 BMP。仅在人机验证端点调用，开销可忽略。

local M = {}

local s_char, s_rep, t_concat, floor, random = string.char, string.rep, table.concat, math.floor, math.random
local le32 = function(n) return s_char(n % 256, floor(n / 256) % 256, floor(n / 65536) % 256, floor(n / 16777216) % 256) end

local DIGITS = {
    ['0'] = { '01110', '10001', '10011', '10101', '11001', '10001', '01110' },
    ['1'] = { '00100', '01100', '00100', '00100', '00100', '00100', '01110' },
    ['2'] = { '01110', '10001', '00001', '00010', '00100', '01000', '11111' },
    ['3'] = { '11111', '00010', '00100', '00010', '00001', '10001', '01110' },
    ['4'] = { '00010', '00110', '01010', '10010', '11111', '00010', '00010' },
    ['5'] = { '11111', '10000', '11110', '00001', '00001', '10001', '01110' },
    ['6'] = { '00110', '01000', '10000', '11110', '10001', '10001', '01110' },
    ['7'] = { '11111', '00001', '00010', '00100', '01000', '01000', '01000' },
    ['8'] = { '01110', '10001', '10001', '01110', '10001', '10001', '01110' },
    ['9'] = { '01110', '10001', '10001', '01111', '00001', '00010', '01100' },
}

local function px(r, g, b) return s_char(b, g, r) end

-- 生成 4 位随机数字
function M.new_code()
    return tostring(random(1000, 9999))
end

-- 渲染 BMP：code 为 4 位数字串
function M.render(code)
    code = code or '0000'
    local W, H, S = 130, 44, 4
    -- 像素缓冲：pix[y][x] = "BGR"
    local pix = {}
    local bg = px(245, 247, 250)
    for y = 1, H do
        local row = {}
        for x = 1, W do row[x] = bg end
        pix[y] = row
    end
    -- 背景噪点
    for _ = 1, 420 do
        local x, y = random(1, W), random(1, H)
        local v = random(170, 235)
        pix[y][x] = px(v, v, v + random(-8, 8))
    end
    -- 干扰线（随机折线）
    for _ = 1, 3 do
        local x, y = random(1, W), random(1, H)
        local col = px(random(60, 200), random(60, 200), random(60, 200))
        for _ = 1, 90 do
            if pix[y] and pix[y][x] then pix[y][x] = col end
            x = x + random(-1, 2); y = y + random(-1, 1)
            if x < 1 then x = 1 elseif x > W then x = W end
            if y < 1 then y = 1 elseif y > H then y = H end
        end
    end
    -- 数字
    local ox = 7
    for d = 1, 4 do
        local glyph = DIGITS[code:sub(d, d)] or DIGITS['0']
        local col = px(random(20, 120), random(20, 120), random(20, 120))
        local oy = 8 + random(-2, 2)
        for gy = 1, 7 do
            local row = glyph[gy]
            for gx = 1, 5 do
                if row:sub(gx, gx) == '1' then
                    for sy = 0, S - 1 do
                        local yy = oy + (gy - 1) * S + sy
                        local line = pix[yy]
                        if line then
                            local base = ox + (gx - 1) * S
                            for sx = 0, S - 1 do
                                local xx = base + sx
                                if line[xx] then line[xx] = col end
                            end
                        end
                    end
                end
            end
        end
        ox = ox + 5 * S + 10
    end
    -- 组装 BMP（自底向上）
    local out = { 'BM', le32(54 + W * H * 3), le32(0), le32(54),
        le32(40), le32(W), le32(H), s_char(1, 0, 24, 0), le32(0), le32(W * H * 3), le32(2835), le32(2835), le32(0), le32(0) }
    for y = H, 1, -1 do out[#out + 1] = t_concat(pix[y]) end
    return t_concat(out)
end

return M
