-- HydroVm v5.7 Anti-Spoof & StateMachine Hardening Regression Test
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local src = [[
local h = HYDRO_HASH("v57_anti_spoof")
local s = HYDRO_STRXOR("V57_ANTI_OK")
assert(type(h) == "number" and h > 0, "bad hash")
local sum = 0
for i = 1, 80 do
    if i % 2 == 0 then continue end
    sum = sum + i
end
assert(sum == 1600, "bad sum: " .. tostring(sum))
return s
]]

local function plain_copy(t)
    local o = {}
    for k, v in pairs(t) do o[k] = v end
    return o
end

for _, pname in ipairs({ "HydroMax", "HydroMaxUltra", "AzureGodUltra" }) do
    local cfg = {}
    for k, v in pairs(Presets[pname]) do cfg[k] = v end
    cfg.Seed = 57007
    cfg.Compact = true
    cfg.RetryCount = 0

    local obf = Pipeline:fromConfig(cfg):apply(src)
    assert(obf:find("HydroVm v5.7", 1, true) or obf:find("HydroVm v5.8", 1, true) or obf:find("HydroVm v5.9", 1, true) or obf:find("HydroVm v6.0", 1, true), pname .. ": missing HydroVm v5.7/v5.8/v5.9/v6.0 header")
    assert(not obf:find("[\r\n]"), pname .. ": not 1-line compact")
    assert(not obf:find("getupvalue", 1, true), pname .. ": leaked getupvalue")

    if pname ~= "AzureGodUltra" then
        local _, sc_cnt = obf:gsub("string%.char", "")
        local _, tc_cnt = obf:gsub("table%.concat", "")
        assert(sc_cnt <= 1, pname .. ": extra string.char leak count=" .. tostring(sc_cnt))
        assert(tc_cnt <= 1, pname .. ": extra table.concat leak count=" .. tostring(tc_cnt))
        assert(not obf:find("string.byte", 1, true), pname .. ": leaked plaintext string.byte")
        assert(not obf:find("table.unpack", 1, true), pname .. ": leaked plaintext table.unpack")
    end

    -- 1. Clean execution + Potassium sUNC tolerance
    do
        local env = plain_copy(_G)
        env._G = env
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
        local ok, res = pcall(fn)
        assert(ok and res == "V57_ANTI_OK", pname .. ": clean sUNC run failed: " .. tostring(res))
    end

    -- 2. Clean Roblox-like userdata `game` with clean/C metamethods must pass
    if type(newproxy) == "function" then
        local env = plain_copy(_G)
        env._G = env
        local udGame = newproxy(true)
        local gmt = debug.getmetatable(udGame)
        gmt.__namecall = string.lower -- real C function
        gmt.__index = string.sub      -- real C function
        env.game = udGame
        env.getrawmetatable = debug.getmetatable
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
        local ok, res = pcall(fn)
        assert(ok and res == "V57_ANTI_OK", pname .. ": clean userdata game false-positive: " .. tostring(res))
    end

    -- 3. Tampered string.lower (Lua wrapper) must poison / fail
    do
        local env = plain_copy(_G)
        env._G = env
        env.string = plain_copy(string)
        env.string.lower = function(x) return string.lower(x) end
        env.islclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "Lua"
        end
        env.iscclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "C"
        end
        local fn = assert(loadstring(obf))
        setfenv(fn, env)
        local ok, res = pcall(fn)
        assert((not ok) or res ~= "V57_ANTI_OK", pname .. ": string.lower hook bypassed!")
    end

    -- 4. Hooked userdata game.__namecall (Lua closure via hookmetamethod) must poison / fail
    if type(newproxy) == "function" then
        local env = plain_copy(_G)
        env._G = env
        local udGame = newproxy(true)
        local gmt = debug.getmetatable(udGame)
        gmt.__namecall = function(self, ...) return nil end
        env.game = udGame
        env.getrawmetatable = debug.getmetatable
        env.islclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "Lua"
        end
        env.iscclosure = function(f)
            local i = debug.getinfo(f, "S")
            return i ~= nil and i.what == "C"
        end
        local fn = assert(loadstring(obf))
        setfenv(fn, env)
        local ok, res = pcall(fn)
        assert((not ok) or res ~= "V57_ANTI_OK", pname .. ": userdata game.__namecall hook bypassed!")
    end
end

print("PASS v57-antispoof.lua (zero char/concat tells, userdata __namecall & string.lower guards)")
