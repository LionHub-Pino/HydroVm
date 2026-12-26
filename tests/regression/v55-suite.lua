-- HydroVm v5.5 Regression Suite: v5.5 Macros (Expression + Return), Zero Plaintext Leaks, Zero getupvalue, Potassium/sUNC Clean
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local function plain_copy(t)
    local o = {}
    for k, v in pairs(t) do o[k] = v end
    return o
end

local function make_potassium_env()
    local env = setmetatable({}, { __index = _G })
    env.unpack = nil
    env.table = plain_copy(table); env.table.unpack = _G.unpack
    env.string = plain_copy(string); env.string.dump = nil
    env.debug = plain_copy(debug)
    env.debug.getupvalue = function()
        error("invalid argument #1 to 'getupvalue' (function needs to have upvalues)", 2)
    end
    env.debug.getinfo = function(f, w)
        if type(f) == "number" then error("index out of range", 2) end
        return debug.getinfo(f, w)
    end
    env.debug.gethook = function() return nil end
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

local sample = [[
local function test_all()
    local s1 = HYDRO_STRXOR("SECRET_XOR_V55_TOKEN")
    local s2 = LPH_STRXOR("ANOTHER_XOR_KEY_99")
    local s_empty = HYDRO_STRXOR("")
    local s_long = HYDRO_STRXOR("LONG_STRXOR_PAYLOAD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_END_V55")
    assert(s1 == "SECRET_XOR_V55_TOKEN", "strxor mismatch: " .. tostring(s1))
    assert(s2 == "ANOTHER_XOR_KEY_99", "lph strxor mismatch")
    assert(s_empty == "", "strxor empty mismatch")
    assert(s_long == "LONG_STRXOR_PAYLOAD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_END_V55", "strxor long mismatch")

    local function ret_strxor() return HYDRO_STRXOR("RET_STRXOR_OK") end
    assert(ret_strxor() == "RET_STRXOR_OK", "ret strxor failed")

    local ad1 = HYDRO_ANTIDEBUG()
    local ad2 = LPH_ANTIDEBUG()
    assert(ad1 == true and ad2 == true, "antidebug clean failed")
    local function ret_antidebug() return LPH_ANTIDEBUG() end
    assert(ret_antidebug() == true, "ret antidebug failed")

    assert(HYDRO_SECURE_EQ("alpha_123", "alpha_123") == true, "secure_eq eq failed")
    assert(HYDRO_SECURE_EQ("alpha_123", "alpha_124") == false, "secure_eq neq failed")
    assert(LPH_SECURE_EQ("abc", "ab") == false, "secure_eq len failed")
    assert(HYDRO_SECURE_EQ("", "") == true, "secure_eq empty failed")
    assert(HYDRO_SECURE_EQ(42, 42) == true, "secure_eq num failed")
    assert(HYDRO_SECURE_EQ("42", 42) == false, "secure_eq type failed")
    local function ret_seq(x, y) return HYDRO_SECURE_EQ(x, y) end
    assert(ret_seq("ok", "ok") == true and ret_seq("ok", "no") == false, "ret secure_eq failed")

    local n1 = HYDRO_OBF_NUM(1337)
    local n2 = LPH_OBF_NUM(0)
    local n3 = HYDRO_OBF_NUM(-42)
    assert(n1 == 1337 and n2 == 0 and n3 == -42, "obf_num mismatch")
    local function ret_num() return LPH_OBF_NUM(9001) end
    assert(ret_num() == 9001, "ret obf_num failed")

    return "V55_ALL_OK"
end
return test_all()
]]

local antidebug_sample = [[
local function check_ad()
    return HYDRO_ANTIDEBUG()
end
return check_ad()
]]

for _, preset in ipairs({ "HydroMax", "HydroMaxUltra", "AzureGodUltra" }) do
    local cfg = {}
    for k, v in pairs(Presets[preset]) do cfg[k] = v end
    cfg.Seed = 55001
    cfg.Compact = true
    cfg.RetryCount = 0

    local out = Pipeline:fromConfig(cfg):apply(sample)
    assert(out:find("HydroVm v5.", 1, true) or out:find("HydroVm v6.", 1, true), preset .. ": missing HydroVm v5.x/v6.x header")
    assert(not out:find("[\r\n]"), preset .. ": compact output must be 1 physical line")
    assert(not out:find("getupvalue", 1, true), preset .. ": leaked getupvalue!")
    assert(not out:find("SECRET_XOR_V55_TOKEN", 1, true), preset .. ": strxor plaintext leaked!")
    assert(not out:find("ANOTHER_XOR_KEY_99", 1, true), preset .. ": lph strxor plaintext leaked!")
    assert(not out:find("LONG_STRXOR_PAYLOAD", 1, true), preset .. ": long strxor plaintext leaked!")
    assert(not out:find("RET_STRXOR_OK", 1, true), preset .. ": ret strxor plaintext leaked!")

    -- 1. Standard runtime
    local fn, err = loadstring(out)
    assert(fn, preset .. ": compile failed: " .. tostring(err))
    local res = fn()
    assert(res == "V55_ALL_OK", preset .. ": bad result: " .. tostring(res))

    -- 2. Potassium / sUNC clean runtime
    local pfn = assert(loadstring(out))
    setfenv(pfn, make_potassium_env())
    local pok, pres = pcall(pfn)
    assert(pok and pres == "V55_ALL_OK", preset .. ": Potassium sUNC failed: " .. tostring(pres))

    -- 3. Tamper detection tests on HYDRO_ANTIDEBUG() (disable outer RuntimeChecks to isolate macro)
    local ad_cfg = {
        LuaVersion = "LuaU",
        Seed = 55002,
        Compact = true,
        Steps = {
            { Name = "AzureVM", Settings = { Mode = (preset == "AzureGodUltra") and nil or "StateMachine", LuraphVersion = 15, DecoyDensity = 0.5 } },
        },
    }
    local ad_out = Pipeline:fromConfig(ad_cfg):apply(antidebug_sample)

    -- Clean Potassium env -> true
    do
        local f = assert(loadstring(ad_out))
        setfenv(f, make_potassium_env())
        local ok, r = pcall(f)
        assert(ok and r == true, preset .. ": antidebug clean should return true")
    end
    -- Tampered debug.gethook -> false
    do
        local env = make_potassium_env()
        env.debug.gethook = function() return function() end, "c", 0 end
        local f = assert(loadstring(ad_out))
        setfenv(f, env)
        local ok, r = pcall(f)
        assert(ok and r == false, preset .. ": antidebug gethook tamper should return false")
    end
    -- Tampered iscclosure -> false
    do
        local env = make_potassium_env()
        env.iscclosure = function(fn_arg) if fn_arg == string.byte then return false end return true end
        local f = assert(loadstring(ad_out))
        setfenv(f, env)
        local ok, r = pcall(f)
        assert(ok and r == false, preset .. ": antidebug iscclosure tamper should return false")
    end
    -- Tampered islclosure -> false
    do
        local env = make_potassium_env()
        env.islclosure = function() return false end
        local f = assert(loadstring(ad_out))
        setfenv(f, env)
        local ok, r = pcall(f)
        assert(ok and r == false, preset .. ": antidebug islclosure tamper should return false")
    end

    print(string.format("[PASS] %s bytes=%d -> %s (clean + sUNC + tamper checks)", preset, #out, res))
end

print("V55_SUITE_PASSED")
