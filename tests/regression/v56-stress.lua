-- HydroVm v5.6 Stress & Hardening Suite
-- Tests: Luau `continue` (while/for/for-in/repeat), HYDRO_ENCFUNC key-gating across all 3 presets,
-- mobile-executor C/Lua-closure tolerance, zero debug.getupvalue, 1-line compact, LuaJIT chunked dispatch.
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local src = [[
local function test_continue()
    local s1 = 0
    local i = 0
    while i < 6 do
        i = i + 1
        if i % 2 == 0 then continue end
        s1 = s1 + i
    end
    assert(s1 == 9, "while continue failed: " .. tostring(s1))

    local s2 = 0
    for j = 1, 6 do
        if j == 3 or j == 5 then continue end
        s2 = s2 + j
    end
    assert(s2 == 13, "fornum continue failed: " .. tostring(s2))

    local s3 = 0
    for _, v in ipairs({ 10, 20, 30, 40 }) do
        if v == 20 then continue end
        s3 = s3 + v
    end
    assert(s3 == 80, "forin continue failed: " .. tostring(s3))

    local s4 = 0
    local r = 0
    repeat
        r = r + 1
        if r == 2 then continue end
        s4 = s4 + r
    until r >= 4
    assert(s4 == 8, "repeat continue failed: " .. tostring(s4))

    local keep = 1
    local function continue_var() return keep + 41 end
    assert(continue_var() == 42)
    return true
end

assert(test_continue() == true)

local secret_fn = HYDRO_ENCFUNC(function(x)
    return x * 3 + 7
end, "v56_super_key")
assert(secret_fn(10) == 37, "encfunc failed")

local h1 = HYDRO_STRXOR("V56_STRXOR_CHECK")
assert(h1 == "V56_STRXOR_CHECK")
assert(HYDRO_SECURE_EQ(h1, "V56_STRXOR_CHECK") == true)
assert(HYDRO_SECURE_EQ(h1, "V56_STRXOR_NOPE") == false)
assert(HYDRO_OBF_NUM(2026) == 2026)
assert(HYDRO_ANTIDEBUG() == true)

-- Root-level loop (>64 state steps) to exercise MidChecks in HydroMaxUltra
local root_acc = 0
for k = 1, 25 do
    root_acc = root_acc + k
end
assert(root_acc == 325, "root_acc mismatch: " .. tostring(root_acc))

return "V56_STRESS_OK"
]]

for _, preset in ipairs({ "HydroMax", "HydroMaxUltra", "AzureGodUltra" }) do
    local cfg = {}
    for k, v in pairs(Presets[preset]) do cfg[k] = v end
    cfg.Seed = 56001
    cfg.Compact = true
    cfg.RetryCount = 0

    local out = Pipeline:fromConfig(cfg):apply(src)
    assert(out:find("HydroVm v5.", 1, true) or out:find("HydroVm v6.", 1, true), preset .. ": missing HydroVm v5.x/v6.x header")
    assert(not out:find("[\r\n]"), preset .. ": not 1-line compact")
    assert(not out:find("getupvalue", 1, true), preset .. ": leaked getupvalue")

    local fn = assert(loadstring(out))
    local res = fn()
    assert(res == "V56_STRESS_OK", preset .. ": bad result: " .. tostring(res))

    -- Mobile executor tolerance: xpcall/loadstring/setfenv/table.unpack as Lua closures must NOT false-positive
    local env = {}
    for k, v in pairs(_G) do env[k] = v end
    env._G = env
    env.xpcall = function(f, h, ...) return xpcall(f, h, ...) end
    env.loadstring = function(s, n) return loadstring(s, n) end
    env.islclosure = function(f)
        local info = debug.getinfo(f, "S")
        return info ~= nil and info.what == "Lua"
    end
    env.iscclosure = function(f)
        local info = debug.getinfo(f, "S")
        return info ~= nil and info.what == "C"
    end
    local mfn = assert(loadstring(out))
    setfenv(mfn, env)
    local mok, mres = pcall(mfn)
    assert(mok and mres == "V56_STRESS_OK", preset .. ": mobile executor false-positive: " .. tostring(mres))

    -- Active tamper with SilentPoisoning must block/poison quickly (no infinite loop)
    local tenv = {}
    for k, v in pairs(_G) do tenv[k] = v end
    local fstr = {}
    for k, v in pairs(string) do fstr[k] = v end
    fstr.byte = function(...) return string.byte(...) end
    tenv.string = fstr
    tenv._G = tenv
    local tfn = assert(loadstring(out))
    setfenv(tfn, tenv)
    local tok, tres = pcall(tfn)
    assert((not tok) or tres ~= "V56_STRESS_OK", preset .. ": tamper must not pass or hang!")

    print(string.format("[PASS] %s bytes=%d -> %s", preset, #out, res))
end

print("V56_STRESS_PASSED")
