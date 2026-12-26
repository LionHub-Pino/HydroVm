-- HydroVm v5.2 Hardening Regression Test
-- Verifies coupled S-Box + path accumulator, zero old static tells, active tamper blocking, and Luau macros.
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path
local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local src = [[
local secret = "HV52_REG_SECRET_9944"
local url = "https://pinoazure.xyz/api/session/check"
local acc = 0
for i = 1, 12 do
    acc = acc + i * 2
end
return secret, url, acc
]]

for _, pname in ipairs({ "HydroMax", "HydroMaxUltra" }) do
    local cfg = {}
    for k, v in pairs(Presets[pname]) do cfg[k] = v end
    cfg.Seed = 52052
    cfg.Compact = true
    local obf = Pipeline:fromConfig(cfg):apply(src)

    assert(not obf:find("HV52_REG_SECRET_9944", 1, true), pname .. " leaked secret")
    assert(not obf:find("pinoazure.xyz", 1, true), pname .. " leaked domain")
    assert(not obf:find("LPH>", 1, true), pname .. " leaked Base85 marker")
    assert(not obf:find("<0 then", 1, true), pname .. " leaked <0 decoder tell")
    assert(not obf:find("%97)*((", 1, true), pname .. " leaked %97 predicate")
    assert(not obf:find("%19)*((", 1, true), pname .. " leaked %19 predicate")
    assert(not obf:find("~=0 then return end", 1, true), pname .. " leaked trivial poison bypass")
    assert(not obf:find("_az_ok", 1, true), pname .. " leaked _az_ok literal")

    local old_sig = 0
    for _ in obf:gmatch("%f[%w_][avs]%d%d%d%d+%f[^%w_]") do old_sig = old_sig + 1 end
    assert(old_sig == 0, pname .. " emitted old [avs]NNNN signature count=" .. old_sig)

    local s, u, acc = assert(loadstring(obf))()
    assert(s == "HV52_REG_SECRET_9944" and u == "https://pinoazure.xyz/api/session/check" and acc == 156, pname .. " runtime mismatch")

    -- Active tamper simulation: wrap string.byte -> must error or return poisoned data
    local fstr = {}
    for k, v in pairs(string) do fstr[k] = v end
    fstr.byte = function(...) return string.byte(...) end
    local env = setmetatable({ string = fstr }, { __index = _G })
    local tfn = assert(loadstring(obf))
    setfenv(tfn, env)
    local ok, ts = pcall(tfn)
    assert((not ok) or ts ~= "HV52_REG_SECRET_9944", pname .. " tamper bypassed!")

    -- Potassium / sUNC simulation: debug.getupvalue on C closures & debug.getinfo(level) throw "index out of range"
    local fdbg = {}
    for k, v in pairs(debug) do fdbg[k] = v end
    fdbg.getupvalue = function() error("index out of range", 2) end
    fdbg.getinfo = function(f, w)
        if type(f) == "number" and f >= 2 then error("index out of range", 2) end
        return debug.getinfo(f, w)
    end
    local kenv = setmetatable({ debug = fdbg }, { __index = _G })
    local kfn = assert(loadstring(obf))
    setfenv(kfn, kenv)
    local kok, ks, ku, kacc = pcall(kfn)
    assert(kok and ks == "HV52_REG_SECRET_9944" and ku == "https://pinoazure.xyz/api/session/check" and kacc == 156,
        pname .. " Potassium debug OOR failed: " .. tostring(ks))
end

print("PASS v52-hardening.lua (HydroMax + HydroMaxUltra, zero tells, coupled poisoning, Potassium sUNC)")
