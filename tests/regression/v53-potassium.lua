-- HydroVm v5.3 Potassium / sUNC Hardening Regression Test
-- Proves ZERO debug.getupvalue emissions and active islclosure/iscclosure tamper protection.
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path
local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local src = [[
local secret = "HV53_POTASSIUM_OK"
local sum = 0
for i = 1, 10 do sum = sum + i end
return secret, sum
]]

local function plain_copy(t)
    local o = {}
    for k, v in pairs(t) do o[k] = v end
    return o
end

for _, pname in ipairs({ "AzureGodUltra", "HydroMax", "HydroMaxUltra" }) do
    local cfg = {}
    for k, v in pairs(Presets[pname]) do cfg[k] = v end
    cfg.Seed = 53053
    cfg.Compact = true
    local obf = Pipeline:fromConfig(cfg):apply(src)

    assert(obf:find("HydroVm v5.", 1, true) or obf:find("HydroVm v6.", 1, true), pname .. " missing HydroVm v5.x/v6.x header")
    assert(not obf:find("getupvalue", 1, true), pname .. " must not emit getupvalue")

    -- 1. Potassium sUNC simulation: getupvalue always throws exact user error; getinfo(number) throws OOR; string.dump nil
    do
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
        env.iscclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "C"
        end
        env.islclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "Lua"
        end
        local fn = assert(loadstring(obf))
        setfenv(fn, env)
        local ok, s, n = pcall(fn)
        assert(ok and s == "HV53_POTASSIUM_OK" and n == 55, pname .. " Potassium sUNC failed: " .. tostring(s))
    end

    -- 2. Active hook simulation: iscclosure returns false for core C closure -> must block/poison!
    do
        local env = setmetatable({}, { __index = _G })
        env.iscclosure = function(f)
            if f == string.byte then return false end
            return true
        end
        local fn = assert(loadstring(obf))
        setfenv(fn, env)
        local ok, s = pcall(fn)
        assert((not ok) or s ~= "HV53_POTASSIUM_OK", pname .. " iscclosure tamper bypassed!")
    end
end

print("PASS v53-potassium.lua (zero getupvalue, sUNC C-closure sweep, Potassium clean)")
