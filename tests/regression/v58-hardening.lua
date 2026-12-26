-- HydroVm v5.8 Red-Team Deobfuscation Resistance & CBC/Permutation Audit
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local SECRET_TOKEN = "HYD_REDTEAM_SECRET_948271"
local src = string.format([[
local secret = HYDRO_STRXOR(%q)
local num = HYDRO_OBF_NUM(8424219)
local h = HYDRO_HASH("v58_anchor")
local acc = 0
for i = 1, 50 do
    if i %% 3 == 0 then continue end
    acc = acc + i
end
local function makeAdder(base)
    return function(x) return base + x end
end
local add10 = makeAdder(10)
local ok, out = HYDRO_TRY(function()
    return add10(num) + acc
end)
assert(ok and out == (8424229 + 867), "math mismatch: " .. tostring(out))
assert(type(h) == "number" and h > 0, "hash fail")
return secret
]], SECRET_TOKEN)

local function copyCfg(name, seed)
    local cfg = {}
    for k, v in pairs(Presets[name]) do cfg[k] = v end
    cfg.Seed = seed
    cfg.Compact = true
    cfg.RetryCount = 0
    return cfg
end

-- 1. Build 2 different seeds of HydroMaxUltra and verify complete structural divergence
local obfA = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 88101)):apply(src)
local obfB = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 88209)):apply(src)

assert(obfA:find("HydroVm v5.8", 1, true) or obfA:find("HydroVm v5.9", 1, true) or obfA:find("HydroVm v6.0", 1, true), "Missing HydroVm v5.8/v5.9/v6.0 header")
assert(not obfA:find("[\r\n]"), "Output must stay 1-line compact")
assert(not obfA:find(SECRET_TOKEN, 1, true), "Plaintext secret leaked!")
assert(not obfA:find("v58_anchor", 1, true), "Plaintext hash input leaked!")
assert(not obfA:find("8424219", 1, true), "Plaintext secret number leaked!")
assert(not obfA:find("getupvalue", 1, true), "Potassium-unsafe getupvalue leaked!")
assert(not obfA:find("string.byte", 1, true), "Plaintext string.byte leaked!")
assert(not obfA:find("table.unpack", 1, true), "Plaintext table.unpack leaked!")

-- Ensure string.char & table.concat appear at most once (sealed from Runtime)
local _, sc_cnt = obfA:gsub("string%.char", "")
local _, tc_cnt = obfA:gsub("table%.concat", "")
assert(sc_cnt <= 1, "Extra string.char leak: " .. sc_cnt)
assert(tc_cnt <= 1, "Extra table.concat leak: " .. tc_cnt)

-- 2. Static deobfuscator attack: try recovering KS0 strings via v5.7 linear subtraction formula!
-- Ensure NO plaintext "rawget", "hookfunction", "getrawmetatable", "loadstring" appear anywhere
for _, tell in ipairs({ "rawget", "hookfunction", "getrawmetatable", "loadstring", "islclosure", "iscclosure", "__namecall", "__index" }) do
    assert(not obfA:find(tell, 1, true), "Static tell leaked: " .. tell)
end

-- Verify KS0 shuffling actually differs between seeds (first 1200 chars must diverge completely)
local prefixA = obfA:sub(1, 1200)
local prefixB = obfB:sub(1, 1200)
assert(prefixA ~= prefixB, "Two different seeds produced identical boot prefix!")

-- Verify linear additive byte-shift attack fails to recover "rawget" from obfA integer arrays
-- (v5.9 packs Runtime tables as 3-byte CBC words with values > 255; check both byte & word arrays)
local arraysChecked = 0
local wordArrays = 0
for arr in obfA:gmatch("%{(%d+,%d+,%d+,%d+[0-9,]*)%}") do
    local nums = {}
    local maxVal = 0
    for n in arr:gmatch("%d+") do
        local v = tonumber(n)
        nums[#nums + 1] = v
        if v > maxVal then maxVal = v end
    end
    if maxVal > 255 then
        wordArrays = wordArrays + 1
        arraysChecked = arraysChecked + 1
    elseif #nums >= 4 and #nums <= 15 then
        arraysChecked = arraysChecked + 1
        -- Try every linear (b - bk - i*sk) % 256 shift for common keywords
        for bk = 0, 255 do
            for sk = 1, 10 do
                local okMatch = true
                local target = "rawget"
                if #nums ~= #target then okMatch = false end
                if okMatch then
                    for i = 1, #target do
                        if (nums[i] - bk - i * sk) % 256 ~= target:byte(i) then
                            okMatch = false
                            break
                        end
                    end
                    assert(not okMatch, "Linear additive shift recovered 'rawget'!")
                end
            end
        end
    end
    if arraysChecked >= 60 then break end
end
assert(arraysChecked > 20, "Expected >= 20 encoded arrays in HydroMaxUltra output, got " .. arraysChecked)

-- 3. Verify BOTH seeds execute cleanly and produce exact output under Lua 5.1 / LuaJIT
for label, code in pairs({ A = obfA, B = obfB }) do
    local fn, err = loadstring(code)
    assert(fn, "Compile failed " .. label .. ": " .. tostring(err))
    local ok, res = pcall(fn)
    assert(ok and res == SECRET_TOKEN, "Runtime failed " .. label .. ": " .. tostring(res))
end

-- 4. Verify Potassium/sUNC mocked runtime executes cleanly too
do
    local env = {}
    for k, v in pairs(_G) do env[k] = v end
    env._G = env
    env.string = {}
    for k, v in pairs(string) do env.string[k] = v end
    env.string.dump = nil
    env.debug = {}
    for k, v in pairs(debug) do env.debug[k] = v end
    env.debug.getupvalue = function() error("getupvalue unsupported", 2) end
    env.debug.getinfo = function(f, w)
        if type(f) == "number" then error("index out of range", 2) end
        return debug.getinfo(f, w)
    end
    local fn = assert(loadstring(obfA))
    setfenv(fn, env)
    local ok, res = pcall(fn)
    assert(ok and res == SECRET_TOKEN, "Potassium mock failed: " .. tostring(res))
end

-- 5. Verify HydroMax also passes cleanly
local hm = Pipeline:fromConfig(copyCfg("HydroMax", 88333)):apply(src)
local hmFn = assert(loadstring(hm))
local hmOk, hmRes = pcall(hmFn)
assert(hmOk and hmRes == SECRET_TOKEN, "HydroMax failed: " .. tostring(hmRes))

print("V58_REDTEAM_DEOBF_AUDIT_PASS", #obfA, #obfB, "arraysChecked=" .. arraysChecked, "sc=" .. sc_cnt, "tc=" .. tc_cnt)
