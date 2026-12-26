-- HydroVm v5.4 Regression Test: New Macros + Nonlinear Double-SBox + sUNC Clean
package.path = "./src/?.lua;./src/?/init.lua;" .. package.path

local Pipeline = require("azurevm.pipeline")
local Presets  = require("presets")

local sample = [[
local function check()
  local h = HYDRO_HASH("hydro_secret_key")
  local h2 = LPH_HASH("hydro_secret_key")
  assert(h == h2 and type(h) == "number", "hash mismatch")
  local s1 = HYDRO_SPLITSTR("SPLIT_WORLD_2026")
  assert(s1 == "SPLIT_WORLD_2026", "splitstr mismatch: " .. tostring(s1))
  local s2 = HYDRO_BYTES("BYTES_OK!")
  assert(s2 == "BYTES_OK!", "bytes mismatch: " .. tostring(s2))
  assert(HYDRO_ASSUME(1 == 1) == true, "assume failed")
  local jf = HYDRO_JIT(function(x) return x * 3 + 1 end)
  assert(jf(7) == 22, "jit passthrough failed")
  local ok1, r1 = HYDRO_TRY(function() return 40 + 2 end)
  assert(ok1 == true and r1 == 42, "try ok failed")
  local ok2, r2 = LPH_TRY(function() error("boom", 0) end)
  assert(ok2 == false and tostring(r2):find("boom"), "try err failed")
  local function ret_bytes() return HYDRO_BYTES("RET_BYTE_OK") end
  assert(ret_bytes() == "RET_BYTE_OK", "ret bytes failed")
  local enc = HYDRO_ENCFUNC(function(a, b) return a + b end, "k99")
  assert(enc(10, 32) == 42, "encfunc failed")
  return "V54_ALL_OK"
end
return check()
]]

for _, preset in ipairs({ "HydroMax", "HydroMaxUltra", "AzureGodUltra" }) do
  local cfg = {}
  for k, v in pairs(Presets[preset]) do cfg[k] = v end
  cfg.Seed = 54001
  cfg.Compact = true
  cfg.RetryCount = 0
  local out = Pipeline:fromConfig(cfg):apply(sample)
  assert(out:find("HydroVm v5.", 1, true) or out:find("HydroVm v6.", 1, true), preset .. ": missing HydroVm v5.x/v6.x header")
  assert(not out:find("getupvalue", 1, true), preset .. ": leaked getupvalue!")
  assert(not out:find("hydro_secret_key", 1, true), preset .. ": plaintext hash input leaked!")
  assert(not out:find("SPLIT_WORLD_2026", 1, true), preset .. ": splitstr plaintext leaked!")
  assert(not out:find("BYTES_OK!", 1, true), preset .. ": bytes plaintext leaked!")
  assert(not out:find("RET_BYTE_OK", 1, true), preset .. ": ret bytes plaintext leaked!")
  local fn, err = loadstring(out)
  assert(fn, preset .. ": compile failed: " .. tostring(err))
  local res = fn()
  assert(res == "V54_ALL_OK", preset .. ": bad result: " .. tostring(res))
  print(string.format("[PASS] %s bytes=%d -> %s", preset, #out, res))
end
print("V54_MACROS_REGRESSION_PASSED")
