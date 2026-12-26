-- HydroVm v5.9 Hardening, Packed CBC & Runtime Verification Suite
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local function readAll(path)
    local f = assert(io.open(path, "rb"))
    local s = f:read("*a")
    f:close()
    return s
end

local function copyCfg(name, seed, retry)
    local cfg = {}
    for k, v in pairs(Presets[name]) do cfg[k] = v end
    cfg.Seed = seed
    cfg.Compact = true
    cfg.RetryCount = retry
    return cfg
end

local function plainCopy(t)
    local o = {}
    for k, v in pairs(t) do o[k] = v end
    return o
end

local function countPat(s, pat)
    local _, n = s:gsub(pat, "")
    return n
end

local function pack(...)
    return { n = select("#", ...), ... }
end

local function hasStandaloneNum(code, numStr)
    return code:find("[^%d]" .. numStr .. "[^%d]") ~= nil
        or code:find("^" .. numStr .. "[^%d]") ~= nil
        or code:find("[^%d]" .. numStr .. "$") ~= nil
end

local SECRET_STR = "HYD_V59_CBC_SECRET_847291"
local ENC_KEY = "k9p2z7x1"

local src = string.format([[
local s_long = HYDRO_STRXOR(%q)
local s_short = HYDRO_STRXOR("AB9Z")
local n0 = HYDRO_OBF_NUM(0)
local n1 = HYDRO_OBF_NUM(1)
local n2 = HYDRO_OBF_NUM(-77)
local n3 = HYDRO_OBF_NUM(4242)
local n4 = HYDRO_OBF_NUM(98765)
assert(n0 == 0 and n1 == 1 and n2 == -77 and n3 == 4242 and n4 == 98765, "num mismatch")
local enc = HYDRO_ENCFUNC(function(a, b) return a * 3 + b end, %q)
assert(enc(10, 12) == 42, "encfunc mismatch")
local strings = {
    "ep01_alpha", "ep02_bravo", "ep03_charlie", "ep04_delta",
    "ep05_echo", "ep06_foxtrot", "ep07_golf", "ep08_hotel",
    "ep09_india", "ep10_juliet", "ep11_kilo", "ep12_lima",
    "ep13_mike", "ep14_november", "ep15_oscar", "ep16_papa",
}
local joined = 0
for round = 1, 2 do
    for idx = 1, #strings do
        joined = joined + #strings[idx]
    end
end
assert(joined == 2 * 162, "ephemeral ring mismatch: " .. tostring(joined))
local function work(iters)
    local acc = 0
    for i = 1, iters do
        if i %% 2 == 0 then continue end
        acc = acc + i
    end
    return acc
end
assert(work(20) == 100, "work mismatch")
return s_long, s_short, enc(4, 5), work
]], SECRET_STR, ENC_KEY)

-- 1. Two-seed divergence (HydroMaxUltra + RetryCount=3), 1-line compact, header, Prometheus credit
local obf0 = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 59101, 0)):apply(src)
local obfA = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 59101, 3)):apply(src)
local obfB = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 59209, 3)):apply(src)

assert(obfA:find("HydroVm v5.9", 1, true) or obfA:find("HydroVm v6.0", 1, true), "Missing HydroVm v5.9/v6.0 header (seed A)")
assert(obfB:find("HydroVm v5.9", 1, true) or obfB:find("HydroVm v6.0", 1, true), "Missing HydroVm v5.9/v6.0 header (seed B)")
assert(not obfA:find("[\r\n]"), "obfA must stay 1-line compact")
assert(not obfB:find("[\r\n]"), "obfB must stay 1-line compact")
assert(obfA:sub(1, 1200) ~= obfB:sub(1, 1200), "Two seeds produced identical prefix")
assert(obfA ~= obfB, "Two seeds produced identical output")

local readme = readAll("README.md")
local cliSrc = readAll("azure_obf.lua")
assert(readme:find("Prometheus", 1, true) and readme:find("levno-710", 1, true), "README missing Prometheus attribution")
assert(cliSrc:find("Prometheus", 1, true) and cliSrc:find("levno-710", 1, true), "azure_obf.lua missing Prometheus attribution")

-- 2. Zero static tells & plaintext leaks + RetryCount=3 emits zero extra char/concat/byte
local FORBIDDEN = {
    "getupvalue", "string.byte", "table.unpack",
    "__index", "__newindex", "__concat", "__call",
    "rawget", "hookfunction", "getrawmetatable", "loadstring",
    "islclosure", "iscclosure", "getinfo", "gethook", "traceback",
    "216613626", "65599", ">=4 then", "[0]",
    SECRET_STR, ENC_KEY,
}
local FORBIDDEN_NUMS = { "4242", "98765" }
for _, label_code in ipairs({ { "obf0", obf0 }, { "obfA", obfA }, { "obfB", obfB } }) do
    local label, code = label_code[1], label_code[2]
    for _, tell in ipairs(FORBIDDEN) do
        assert(not code:find(tell, 1, true), label .. ": leaked static tell '" .. tell .. "'")
    end
    for _, numStr in ipairs(FORBIDDEN_NUMS) do
        assert(not hasStandaloneNum(code, numStr), label .. ": leaked standalone number '" .. numStr .. "'")
    end
end

local sc0, tc0, sb0 = countPat(obf0, "string%.char"), countPat(obf0, "table%.concat"), countPat(obf0, "string%.byte")
local scA, tcA, sbA = countPat(obfA, "string%.char"), countPat(obfA, "table%.concat"), countPat(obfA, "string%.byte")
assert(sc0 <= 1 and tc0 <= 1 and sb0 == 0, "obf0 stdlib counts bad: " .. sc0 .. "," .. tc0 .. "," .. sb0)
assert(scA <= 1 and tcA <= 1 and sbA == 0, "obfA (RetryCount=3) stdlib counts bad: " .. scA .. "," .. tcA .. "," .. sbA)
assert(scA == sc0 and tcA == tc0 and sbA == sb0, "RetryCount=3 added extra stdlib tells")

-- 3. Packed 3-byte CBC word arrays (Runtime prelude must have zero {d,d,d,d} byte arrays)
local wordArrays, byteArrays = 0, 0
local firstBytePos = nil
local lastWordPos = 0
local pos = 1
while true do
    local s, e, inner = obfA:find("%{(%d+,%d+,%d+,%d+[0-9,]*)%}", pos)
    if not s then break end
    local nums, maxVal = {}, 0
    for n in inner:gmatch("%d+") do
        local v = tonumber(n)
        nums[#nums + 1] = v
        if v > maxVal then maxVal = v end
    end
    if maxVal > 255 then
        wordArrays = wordArrays + 1
        lastWordPos = s
    else
        byteArrays = byteArrays + 1
        if not firstBytePos then firstBytePos = s end
        if #nums == 6 then
            for bk = 0, 255 do
                for sk = 1, 10 do
                    local hit = true
                    local target = "rawget"
                    for i = 1, #target do
                        if (nums[i] - bk - i * sk) % 256 ~= target:byte(i) then
                            hit = false
                            break
                        end
                    end
                    assert(not hit, "Linear shift recovered 'rawget' from byte array!")
                end
            end
        end
    end
    pos = e + 1
end
assert(wordArrays >= 6, "Expected >= 6 packed 3-byte CBC word arrays, got " .. wordArrays)
if firstBytePos then
    assert(firstBytePos > lastWordPos, "Unexpected {d,d,d,d} byte array inside packed Runtime word region")
end

-- Check Runtime prelude specifically emits zero {d,d,d,d} byte arrays (Retry wrapper uses base-M ints)
local Runtime = require("azurevm.vm.runtime")
local rtOut = Runtime.wrap("return function() return 1 end", {}, {
    RuntimeChecks = true, RobloxAntiTamper = true, SilentPoisoning = true,
    Compact = true, Seed = 59101, RetryCount = 0,
})
for inner in rtOut:gmatch("%{(%d+,%d+,%d+,%d+[0-9,]*)%}") do
    local maxVal = 0
    for n in inner:gmatch("%d+") do
        local v = tonumber(n)
        if v > maxVal then maxVal = v end
    end
    assert(maxVal > 255, "Runtime.wrap leaked {d,d,d,d} byte array: " .. inner:sub(1, 30))
end

-- 4. Runtime execution: both seeds, clean run, Potassium/sUNC mock, ephemeral strings
local function checkRun(code, label, env)
    local fn, err = loadstring(code)
    assert(fn, label .. ": compile failed: " .. tostring(err))
    if env then setfenv(fn, env) end
    local ok, s1, s2, ev, work = pcall(fn)
    assert(ok and s1 == SECRET_STR and s2 == "AB9Z" and ev == 17 and type(work) == "function",
        label .. ": runtime failed: " .. tostring(s1))
    assert(work(250) == 15625, label .. ": work(250) mismatch")
    return work
end

checkRun(obf0, "obf0")
checkRun(obfA, "obfA")
checkRun(obfB, "obfB")

-- Potassium/sUNC mock
do
    local env = plainCopy(_G); env._G = env
    env.string = plainCopy(string); env.string.dump = nil
    env.debug = plainCopy(debug)
    env.debug.getupvalue = function() error("getupvalue unsupported", 2) end
    env.debug.getinfo = function(f, w)
        if type(f) == "number" then error("index out of range", 2) end
        return debug.getinfo(f, w)
    end
    env.iscclosure = function(f)
        local i = debug.getinfo(f, "S")
        return i ~= nil and i.what == "C"
    end
    env.islclosure = function(f)
        local i = debug.getinfo(f, "S")
        return i ~= nil and i.what == "Lua"
    end
    checkRun(obfA, "sUNC_mock", env)
end

-- 5. Post-init CK0(2) check: string.lower swap caught AFTER clean invocation
do
    local env = plainCopy(_G); env._G = env
    env.string = plainCopy(string)
    local work = checkRun(obfA, "post_init_clean", env)
    env.string.lower = function(x) return string.lower(x) end
    local ok, res = pcall(work, 250)
    assert((not ok) or res ~= 15625, "CK0(2) failed to catch post-init string.lower swap!")
end

-- 6. Userdata game.__namecall / game.__index mock (clean C passes; Lua closure fails)
if type(newproxy) == "function" then
    local function makeGameEnv(ncFn, idxFn)
        local env = plainCopy(_G); env._G = env
        local ud = newproxy(true)
        local gmt = debug.getmetatable(ud)
        gmt.__namecall = ncFn
        gmt.__index = idxFn
        env.game = ud
        env.getrawmetatable = debug.getmetatable
        env.iscclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "C"
        end
        env.islclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "Lua"
        end
        return env
    end

    -- Clean C metamethods pass
    checkRun(obfA, "clean_game_C", makeGameEnv(string.lower, string.sub))

    -- Lua __namecall rejected
    local fnNC = assert(loadstring(obfA))
    setfenv(fnNC, makeGameEnv(function() return nil end, string.sub))
    local okNC, rNC = pcall(fnNC)
    assert((not okNC) or rNC ~= SECRET_STR, "game.__namecall Lua closure bypassed!")

    -- Lua __index rejected
    local fnIdx = assert(loadstring(obfA))
    setfenv(fnIdx, makeGameEnv(string.lower, function() return nil end))
    local okIdx, rIdx = pcall(fnIdx)
    assert((not okIdx) or rIdx ~= SECRET_STR, "game.__index Lua closure bypassed!")
end

-- 7. HYDRO_OBF_NUM across 6 seeds / varied inputs exercises all 4 modes
for seed = 59001, 59006 do
    local nsrc = "return { HYDRO_OBF_NUM(0), HYDRO_OBF_NUM(7), HYDRO_OBF_NUM(-313), HYDRO_OBF_NUM(12345), HYDRO_OBF_NUM(250000) }"
    local nout = Pipeline:fromConfig(copyCfg("HydroMaxUltra", seed, 0)):apply(nsrc)
    assert(not hasStandaloneNum(nout, "12345") and not hasStandaloneNum(nout, "250000"), "OBF_NUM leaked plaintext on seed " .. seed)
    local t = assert(loadstring(nout))()
    assert(t[1] == 0 and t[2] == 7 and t[3] == -313 and t[4] == 12345 and t[5] == 250000, "OBF_NUM mismatch on seed " .. seed)
end

-- 8. RetryCount=3 transient recovery + exhausted retry error + trailing-nil varargs
do
    local rsrc = "return flaky(...)"
    local robf = Pipeline:fromConfig(copyCfg("HydroMaxUltra", 59333, 3)):apply(rsrc)
    assert(countPat(robf, "string%.char") <= 1 and countPat(robf, "table%.concat") <= 1 and countPat(robf, "string%.byte") == 0,
        "retry payload leaked stdlib tells")

    local calls, token = 0, {}
    local env = plainCopy(_G); env._G = env
    env.flaky = function(...)
        calls = calls + 1
        if calls <= 3 then error(token, 0) end
        return nil, false, select(2, ...), "V59_RETRY_OK", nil
    end
    local fn = assert(loadstring(robf))
    setfenv(fn, env)
    local res = pack(fn(nil, "MID", nil))
    assert(calls == 4, "expected 4 attempts (1 + 3 retries), got " .. tostring(calls))
    assert(res.n == 5 and res[1] == nil and res[2] == false and res[3] == "MID" and res[4] == "V59_RETRY_OK" and res[5] == nil,
        "retry varargs/trailing-nil mismatch")

    calls = 0
    env.flaky = function() calls = calls + 1; error(token, 0) end
    local fnFail = assert(loadstring(robf))
    setfenv(fnFail, env)
    local ok, err = pcall(fnFail)
    assert((not ok) and err == token and calls == 4, "exhausted retry did not surface original error")
end

-- 9. HydroMax (RetryCount=3) smoke check
local hm = Pipeline:fromConfig(copyCfg("HydroMax", 59444, 3)):apply(src)
assert((hm:find("HydroVm v5.9", 1, true) or hm:find("HydroVm v6.0", 1, true)) and not hm:find("[\r\n]"), "HydroMax header/compact fail")
checkRun(hm, "HydroMax_r3")

print(string.format("V59_HARDENING_PASS obf0=%d obfA=%d obfB=%d hm=%d words=%d bytes=%d sc=%d tc=%d sb=%d",
    #obf0, #obfA, #obfB, #hm, wordArrays, byteArrays, scA, tcA, sbA))
