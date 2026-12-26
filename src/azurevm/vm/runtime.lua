-- Clean-room Host-Primitive Sealing & Initialization Recovery for AzureVM (HydroVm v5.9)
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)
-- Never emits plaintext internal branding, error strings, or debug/coroutine field names in static output.

local Seed = require("azurevm.frontend.seed")

local Runtime = {}

local RAW_STRS = {
    ERR_PAYLOAD  = "AzureVM payload integrity check failed",
    ERR_RUNTIME  = "AzureVM runtime integrity check failed",
    ERR_NO_YIELD = "AzureVM initializer must not yield",
    ERR_UNAVAIL  = "AzureVM protected initialization is unavailable",
}

local NEUTRAL_STRS = {
    ERR_PAYLOAD  = "E_INIT_01",
    ERR_RUNTIME  = "E_INIT_02",
    ERR_NO_YIELD = "E_INIT_03",
    ERR_UNAVAIL  = "E_INIT_04",
}

local RAW_NEEDLES = {
    "hook", "spy", "dump", "deobf", "extractor",
    "disassembler", "tracer", "profiler", "unluac", "luadec",
}

local RAW_KS = {
    "table", "function", "dead", "AZ", "A", "Z", "aAZb",
    "ZZ", "string", "S", "Lua", "main", "", "suspended",
    "f", "s", "[C]", "a", "C", "u",
    "c", "l", "r",
    "type", "error", "select", "tostring", "pcall", "xpcall", "coroutine", "math",
    "unpack", "byte", "char", "sub", "gsub", "find", "lower", "dump", "rep",
    "concat", "floor", "setmetatable", "getmetatable", "insert", "rawget", "rawset",
    "setfenv", "loadstring", "create", "resume", "wrap", "rawequal", "debug", "_G",
    "__index", "__newindex", "__concat", "__call",
    -- HydroVm v5.9: moved all coroutine/debug dot-field accesses into shuffled KS0
    "status", "getinfo", "info", "gethook", "traceback",
    "what", "source", "short_src", "func",
}

local RAW_RBX = {
    "islclosure", "hookfunction", "hookmetamethod", "replaceclosure",
    "setreadonly", "newcclosure", "request", "http_request",
    "syn", "http", "getgenv", "getrawmetatable",
    "pcall", "xpcall", "error", "type", "setmetatable", "getmetatable", "rawequal",
    "iscclosure", "userdata", "game", "__namecall", "__index",
}

local STDLIB_EXPORT_ORDER = {
    "CF", "CAT", "BF", "FLR", "UNP", "SEL", "TS", "RG", "RS", "RE", "T", "E", "P", "XP",
}

local function mod_inv_256(a)
    for x = 1, 255, 2 do
        if (a * x) % 256 == 1 then return x end
    end
    return 1
end

local function pack_bytes_words(bytes, k_off, prng)
    local n = #bytes
    local words = { tostring((n + k_off) % 65536) }
    for i = 1, n, 3 do
        local b0 = bytes[i]
        local b1 = bytes[i + 1] or prng:range(0, 255)
        local b2 = bytes[i + 2] or prng:range(0, 255)
        local w = b0 + b1 * 256 + b2 * 65536
        words[#words + 1] = string.format("%.0f", w)
    end
    return table.concat(words, ",")
end

local function encode_cbc_bytes(raw_bytes, k_off, base_k, step_k, mul_k)
    local prev = (k_off + base_k) % 256
    local out = {}
    for i = 1, #raw_bytes do
        local p = raw_bytes[i]
        local c = (p * mul_k + prev + i * step_k + base_k) % 256
        out[i] = c
        prev = (prev * 2 + c + p * 2) % 256
    end
    return out
end

local function encode_str_expr(s, dec_fn, prng, base_k, step_k, mul_k)
    if s == "" then return '""' end
    if #s >= 65536 then
        error("[AzureVM] Runtime string exceeds 65535 bytes", 2)
    end
    local k_off = prng:range(1, 220)
    local raw = {}
    for i = 1, #s do
        raw[i] = s:byte(i)
    end
    local enc = encode_cbc_bytes(raw, k_off, base_k, step_k, mul_k)
    return string.format("%s({%s},%d)", dec_fn, pack_bytes_words(enc, k_off, prng), k_off)
end

local function encode_bank_expr(arr, dec_fn, prng, base_k, step_k, mul_k)
    local raw = {}
    for i = 1, #arr do
        local s = arr[i]
        local sl = #s
        if sl >= 256 then
            error("[AzureVM] Runtime bank entry exceeds 255 bytes", 2)
        end
        raw[#raw + 1] = sl
        for j = 1, sl do
            raw[#raw + 1] = s:byte(j)
        end
    end
    if #raw >= 65536 then
        error("[AzureVM] Runtime string bank exceeds 65535 bytes", 2)
    end
    local k_off = prng:range(1, 220)
    local enc = encode_cbc_bytes(raw, k_off, base_k, step_k, mul_k)
    return string.format("%s({%s},%d,1)", dec_fn, pack_bytes_words(enc, k_off, prng), k_off)
end

function Runtime.validate(options)
    local retries = options.InitializationRetries
    if retries == nil then retries = 0 end
    if type(retries) ~= "number" or retries ~= math.floor(retries) or retries < 0 or retries > 2 then
        error("[AzureVM] InitializationRetries must be an integer from 0 to 2", 2)
    end
    if options.RuntimeChecks ~= nil and type(options.RuntimeChecks) ~= "boolean" then
        error("[AzureVM] RuntimeChecks must be a boolean", 2)
    end
    return retries
end

local PRELUDE_TMPL = [=[
local @@EG0@@=(getfenv and getfenv()) or _ENV or _G
local @@CF0@@,@@CAT0@@=string.char,table.concat
local function @@DEC0@@(@@DT0@@,@@DK0@@,@@DM1@@)
 local @@DO0@@,@@PR0@@,@@DL1@@,@@DI1@@={},(@@DK0@@+__BK__)%256,(@@DT0@@[1]-@@DK0@@)%65536,1
 local @@BO0@@,@@BL0@@,@@BI0@@
 if @@DM1@@ then @@BO0@@,@@BL0@@,@@BI0@@={},nil,0 end
 for @@DW0@@=2,#@@DT0@@ do
  local @@WV0@@=@@DT0@@[@@DW0@@]
  for @@BJ0@@=1,3 do
   if @@DI1@@>@@DL1@@ then break end
   local @@VL0@@=@@WV0@@%256
   @@WV0@@=(@@WV0@@-@@VL0@@)/256
   local @@OK0@@=((@@VL0@@-@@PR0@@-@@DI1@@*__SK__-__BK__)*__IM__)%256
   @@PR0@@=(@@PR0@@*2+@@VL0@@+@@OK0@@*2)%256
   if @@DM1@@ then
    if @@BL0@@==nil then
     @@BL0@@=@@OK0@@ @@BI0@@=0
     if @@BL0@@==0 then @@DO0@@[#@@DO0@@+1]="" @@BL0@@=nil end
    else
     @@BI0@@=@@BI0@@+1 @@BO0@@[@@BI0@@]=@@CF0@@(@@OK0@@)
     if @@BI0@@==@@BL0@@ then @@DO0@@[#@@DO0@@+1]=@@CAT0@@(@@BO0@@) @@BO0@@={} @@BL0@@=nil end
    end
   else
    @@DO0@@[@@DI1@@]=@@CF0@@(@@OK0@@)
   end
   @@DI1@@=@@DI1@@+1
  end
 end
 if @@DM1@@ then return @@DO0@@ end
 return @@CAT0@@(@@DO0@@)
end
local @@KS0@@=@@KS_INIT@@
__RK_DECL__
local @@T0@@,@@E0@@,@@S0@@,@@TS0@@=@@EG0@@[@@KS0@@[24]],@@EG0@@[@@KS0@@[25]],@@EG0@@[@@KS0@@[26]],@@EG0@@[@@KS0@@[27]]
local @@P0@@,@@XP0@@,@@CO0@@=@@EG0@@[@@KS0@@[28]],@@EG0@@[@@KS0@@[29]],@@EG0@@[@@KS0@@[30]]
local @@SL0@@,@@TL0@@,@@ML0@@=@@EG0@@[@@KS0@@[9]],@@EG0@@[@@KS0@@[1]],@@EG0@@[@@KS0@@[31]]
local @@SS0@@=@@T0@@(@@SL0@@)==@@KS0@@[1] and @@SL0@@ or {}
local @@ST0@@=@@T0@@(@@TL0@@)==@@KS0@@[1] and @@TL0@@ or {}
local @@SM0@@=@@T0@@(@@ML0@@)==@@KS0@@[1] and @@ML0@@ or {}
local @@UNP0@@=@@EG0@@[@@KS0@@[32]] or @@ST0@@[@@KS0@@[32]]
local @@BF0@@,@@SF0@@,@@GF0@@,@@FF0@@=@@SS0@@[@@KS0@@[33]],@@SS0@@[@@KS0@@[35]],@@SS0@@[@@KS0@@[36]],@@SS0@@[@@KS0@@[37]]
local @@LW0@@,@@DM0@@,@@RP0@@=@@SS0@@[@@KS0@@[38]],@@SS0@@[@@KS0@@[39]],@@SS0@@[@@KS0@@[40]]
local @@FLR0@@,@@SMT0@@,@@GMT0@@=@@SM0@@[@@KS0@@[42]],@@EG0@@[@@KS0@@[43]],@@EG0@@[@@KS0@@[44]]
local @@INS0@@,@@TUP0@@=@@ST0@@[@@KS0@@[45]],@@ST0@@[@@KS0@@[32]]
local @@RG0@@,@@RS1@@,@@SFE0@@,@@LS0@@=@@EG0@@[@@KS0@@[46]],@@EG0@@[@@KS0@@[47]],@@EG0@@[@@KS0@@[48]],@@EG0@@[@@KS0@@[49]]
local @@CC1@@,@@CR1@@,@@CW1@@=@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@[@@KS0@@[50]] or nil,@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@[@@KS0@@[51]] or nil,@@T0@@(@@CO0@@)==@@KS0@@[1] and @@CO0@@[@@KS0@@[52]] or nil
local @@DBG0@@=@@T0@@(@@EG0@@[@@KS0@@[54]])==@@KS0@@[1] and @@EG0@@[@@KS0@@[54]] or nil
local @@RE0@@=@@EG0@@[@@KS0@@[53]]
local @@PS0@@=0
local @@SH0@@=@@CF0@@(35)
local function @@PK0@@(...)return {n=@@S0@@(@@SH0@@,...),...}end
local function @@CC0@@(@@CB0@@,...)
 if @@T0@@(@@CO0@@)~=@@KS0@@[1] or @@T0@@(@@CO0@@[@@KS0@@[50]])~=@@KS0@@[2] or @@T0@@(@@CO0@@[@@KS0@@[51]])~=@@KS0@@[2] or @@T0@@(@@CO0@@[@@KS0@@[60]])~=@@KS0@@[2] then
  return false,@@ERR_UNAVAIL@@
 end
 local @@AG0@@=@@PK0@@(...)
 local @@TH0@@=@@CO0@@[@@KS0@@[50]](function()return @@CB0@@(@@UNP0@@(@@AG0@@,1,@@AG0@@.n))end)
 local @@RS0@@=@@PK0@@(@@CO0@@[@@KS0@@[51]](@@TH0@@))
 if @@RS0@@[1] and @@CO0@@[@@KS0@@[60]](@@TH0@@)~=@@KS0@@[3] then return false,@@ERR_NO_YIELD@@ end
 return @@UNP0@@(@@RS0@@,1,@@RS0@@.n)
end
local @@PC0@@=@@T0@@(@@P0@@)==@@KS0@@[2] and @@P0@@ or @@CC0@@
local function @@CK0@@(@@RC0@@)
 __CK_BODY__
end
local function @@TE0@@(@@V0@@)
 if @@T0@@(@@V0@@)~=@@KS0@@[9] then return false end
 return @@FF0@@(@@V0@@,@@ERR_PAYLOAD@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_RUNTIME@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_NO_YIELD@@,1,true)~=nil or @@FF0@@(@@V0@@,@@ERR_UNAVAIL@@,1,true)~=nil
end
local function @@RI0@@(@@CB0@@,@@RT0@@)
 local @@LF0@@
 for @@AT0@@=1,@@RT0@@+1 do
  local @@OK0@@,@@VL0@@
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   @@OK0@@,@@VL0@@=@@XP0@@(@@CB0@@,function(@@PR0@@)return @@PR0@@ end)
  else @@OK0@@,@@VL0@@=@@PC0@@(@@CB0@@) end
  if @@OK0@@ then return @@VL0@@ end
  if @@TE0@@(@@VL0@@) then @@E0@@(@@VL0@@,0)end
  @@LF0@@=@@VL0@@
 end
 @@E0@@(@@LF0@@,0)
end
]=]

local ROBLOX_FAST_TMPL = [=[
 local @@ILC@@,@@ICC@@,@@RMF0@@
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  @@ILC@@,@@ICC@@,@@RMF0@@=@@EG0@@[@@RK0@@[1]],@@EG0@@[@@RK0@@[20]],@@EG0@@[@@RK0@@[12]]
  if @@T0@@(@@ILC@@)==@@KS0@@[2] then
   local @@OK0@@,@@RV0@@=@@PC0@@(@@ILC@@,@@LW0@@)
   if @@OK0@@ and @@RV0@@==true then @@FC0@@(212) end
   @@OK0@@,@@RV0@@=@@PC0@@(@@ILC@@,@@BF0@@)
   if @@OK0@@ and @@RV0@@==true then @@FC0@@(214) end
   @@OK0@@,@@RV0@@=@@PC0@@(@@ILC@@,@@P0@@)
   if @@OK0@@ and @@RV0@@==true then @@FC0@@(211) end
   @@OK0@@,@@RV0@@=@@PC0@@(@@ILC@@,@@S0@@)
   if @@OK0@@ and @@RV0@@==true then @@FC0@@(223) end
  end
  local @@UDM0@@=@@EG0@@[@@RK0@@[22]]
  if @@T0@@(@@UDM0@@)==@@RK0@@[21] then
   local @@OK0@@,@@GMG0@@
   if @@T0@@(@@RMF0@@)==@@KS0@@[2] then @@OK0@@,@@GMG0@@=@@PC0@@(@@RMF0@@,@@UDM0@@)
   elseif @@T0@@(@@GMT0@@)==@@KS0@@[2] then @@OK0@@,@@GMG0@@=@@PC0@@(@@GMT0@@,@@UDM0@@) end
   if @@OK0@@ and @@T0@@(@@GMG0@@)==@@KS0@@[1] then
    for @@HI0@@=23,24 do
     local @@HF0@@=@@GMG0@@[@@RK0@@[@@HI0@@]]
     if @@T0@@(@@HF0@@)==@@KS0@@[2] then
      if @@T0@@(@@DM0@@)==@@KS0@@[2] and @@PC0@@(@@DM0@@,@@HF0@@) then @@FC0@@(253) end
      if @@T0@@(@@ILC@@)==@@KS0@@[2] then
       local @@OK1@@,@@RV1@@=@@PC0@@(@@ILC@@,@@HF0@@)
       if @@OK1@@ and @@RV1@@==true then @@FC0@@(255) end
      end
      if @@T0@@(@@ICC@@)==@@KS0@@[2] then
       local @@OK1@@,@@RV1@@=@@PC0@@(@@ICC@@,@@HF0@@)
       if @@OK1@@ and @@RV1@@==false then @@FC0@@(257) end
      end
      if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[61]])==@@KS0@@[2] then
       local @@OK1@@,@@DI0@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],@@HF0@@,@@KS0@@[10])
       if @@OK1@@ and @@T0@@(@@DI0@@)==@@KS0@@[1] and @@DI0@@[@@KS0@@[65]] and @@DI0@@[@@KS0@@[65]]~=@@KS0@@[19] then @@FC0@@(259) end
      elseif @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[62]])==@@KS0@@[2] then
       local @@OK1@@,@@WS0@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],@@HF0@@,@@KS0@@[16])
       if @@OK1@@ and @@WS0@@~=nil and @@WS0@@~=@@KS0@@[17] and @@WS0@@~=@@KS0@@[19] then @@FC0@@(259) end
      end
     end
    end
   end
  end
 end
]=]

local CK_BODY_TMPL = [=[
 local @@PF0@@=0
 local function @@FC0@@(@@DL0@@)
  __FC_BODY__
 end
 if @@T0@@(@@BF0@@)~=@@KS0@@[2] or @@T0@@(@@CF0@@)~=@@KS0@@[2] or @@T0@@(@@SF0@@)~=@@KS0@@[2] or @@T0@@(@@GF0@@)~=@@KS0@@[2] or @@T0@@(@@FF0@@)~=@@KS0@@[2] or @@T0@@(@@CAT0@@)~=@@KS0@@[2] or @@T0@@(@@FLR0@@)~=@@KS0@@[2] or @@T0@@(@@SMT0@@)~=@@KS0@@[2] or @@T0@@(@@GMT0@@)~=@@KS0@@[2] or @@T0@@(@@UNP0@@)~=@@KS0@@[2] then @@FC0@@(11)end
 if @@BF0@@(@@KS0@@[4],1)~=65 or @@CF0@@(65,90)~=@@KS0@@[4] or @@SF0@@(@@KS0@@[7],2,3)~=@@KS0@@[4] or @@GF0@@(@@KS0@@[4],@@KS0@@[5],@@KS0@@[6])~=@@KS0@@[8] or @@CAT0@@({@@KS0@@[5],@@KS0@@[6]})~=@@KS0@@[4] or @@FLR0@@(1.75)~=1 then @@FC0@@(23)end
 if (@@KS0@@[5]..@@KS0@@[6])~=@@KS0@@[4] or @@BF0@@(@@KS0@@[4],2)~=90 then @@FC0@@(37)end
 if @@EG0@@[@@KS0@@[24]]~=@@T0@@ or @@EG0@@[@@KS0@@[25]]~=@@E0@@ or @@EG0@@[@@KS0@@[26]]~=@@S0@@ or @@EG0@@[@@KS0@@[27]]~=@@TS0@@ or (@@T0@@(@@P0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[28]]~=@@P0@@) or (@@T0@@(@@XP0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[29]]~=@@XP0@@) or (@@T0@@(@@RG0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[46]]~=@@RG0@@) or (@@T0@@(@@RS1@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[47]]~=@@RS1@@) or (@@T0@@(@@SFE0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[48]]~=@@SFE0@@) or (@@T0@@(@@LS0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[49]]~=@@LS0@@) or @@T0@@(@@EG0@@[@@KS0@@[9]])~=@@KS0@@[1] or @@T0@@(@@EG0@@[@@KS0@@[1]])~=@@KS0@@[1] or @@T0@@(@@EG0@@[@@KS0@@[31]])~=@@KS0@@[1] or @@EG0@@[@@KS0@@[9]][@@KS0@@[33]]~=@@BF0@@ or @@EG0@@[@@KS0@@[9]][@@KS0@@[34]]~=@@CF0@@ or @@EG0@@[@@KS0@@[9]][@@KS0@@[35]]~=@@SF0@@ or @@EG0@@[@@KS0@@[9]][@@KS0@@[36]]~=@@GF0@@ or @@EG0@@[@@KS0@@[9]][@@KS0@@[37]]~=@@FF0@@ or (@@T0@@(@@LW0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[9]][@@KS0@@[38]]~=@@LW0@@) or (@@T0@@(@@RP0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[9]][@@KS0@@[40]]~=@@RP0@@) or @@EG0@@[@@KS0@@[1]][@@KS0@@[41]]~=@@CAT0@@ or (@@T0@@(@@INS0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[1]][@@KS0@@[45]]~=@@INS0@@) or (@@T0@@(@@TUP0@@)==@@KS0@@[2] and @@EG0@@[@@KS0@@[1]][@@KS0@@[32]]~=@@TUP0@@) or @@EG0@@[@@KS0@@[31]][@@KS0@@[42]]~=@@FLR0@@ or @@EG0@@[@@KS0@@[43]]~=@@SMT0@@ or @@EG0@@[@@KS0@@[44]]~=@@GMT0@@ then @@FC0@@(71)end
 if @@T0@@(@@CO0@@)==@@KS0@@[1] and ((@@T0@@(@@CC1@@)==@@KS0@@[2] and @@CO0@@[@@KS0@@[50]]~=@@CC1@@) or (@@T0@@(@@CR1@@)==@@KS0@@[2] and @@CO0@@[@@KS0@@[51]]~=@@CR1@@) or (@@T0@@(@@CW1@@)==@@KS0@@[2] and @@CO0@@[@@KS0@@[52]]~=@@CW1@@)) then @@FC0@@(72)end
 if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[63]])==@@KS0@@[2] then
  local @@OK0@@,@@GH0@@,@@GM0@@,@@GC0@@=@@PC0@@(@@DBG0@@[@@KS0@@[63]])
  if @@OK0@@ and @@GH0@@~=nil and @@T0@@(@@GM0@@)==@@KS0@@[9] and (@@FF0@@(@@GM0@@,@@KS0@@[21],1,true) or @@FF0@@(@@GM0@@,@@KS0@@[22],1,true) or @@FF0@@(@@GM0@@,@@KS0@@[23],1,true)) then @@FC0@@(119)end
 end
 __ROBLOX_FAST__
 if @@RC0@@==2 then return end
 if @@GMT0@@(@@EG0@@[@@KS0@@[9]])~=nil or @@GMT0@@(@@EG0@@[@@KS0@@[1]])~=nil or @@GMT0@@(@@EG0@@[@@KS0@@[31]])~=nil or (@@T0@@(@@EG0@@[@@KS0@@[55]])==@@KS0@@[1] and @@GMT0@@(@@EG0@@[@@KS0@@[55]])~=nil) then @@FC0@@(205)end
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  local @@EMT0@@=@@GMT0@@(@@EG0@@)
  if @@T0@@(@@EMT0@@)==@@KS0@@[1] and (@@T0@@(@@EMT0@@[@@KS0@@[56]])==@@KS0@@[2] or @@EMT0@@[@@KS0@@[57]]~=nil) then @@FC0@@(209)end
 end
 __DRAIN_1__
 if @@T0@@(@@GMT0@@)==@@KS0@@[2] then
  local @@MV0@@=@@GMT0@@(@@KS0@@[13])
  if @@T0@@(@@MV0@@)==@@KS0@@[1] then
   if @@MV0@@[@@KS0@@[58]]~=nil then @@FC0@@(44)end
   if @@MV0@@[@@KS0@@[56]]~=nil then
    local @@MI0@@=@@MV0@@[@@KS0@@[56]]
    if @@MI0@@~=@@EG0@@[@@KS0@@[9]] and (@@T0@@(@@MI0@@)~=@@KS0@@[1] or @@MI0@@[@@KS0@@[33]]~=@@BF0@@ or @@MI0@@[@@KS0@@[34]]~=@@CF0@@ or @@MI0@@[@@KS0@@[35]]~=@@SF0@@ or @@MI0@@[@@KS0@@[37]]~=@@FF0@@) then @@FC0@@(43) end
   end
  end
 end
 local _,@@ER1@@=@@PC0@@(function()return ({})+1 end);local _,@@ER2@@=@@PC0@@(function()@@E0@@(@@KS0@@[4],1)end)
 if @@T0@@(@@ER1@@)~=@@KS0@@[9] or @@T0@@(@@ER2@@)~=@@KS0@@[9] or #@@ER2@@<=#@@KS0@@[4] then @@FC0@@(47)end
 local @@PFX@@=@@SF0@@(@@ER2@@,1,#@@ER2@@-#@@KS0@@[4])
 if @@SF0@@(@@ER2@@,#@@PFX@@+1)~=@@KS0@@[4] or @@SF0@@(@@ER1@@,1,#@@PFX@@)~=@@PFX@@ then @@FC0@@(49)end
 local _,@@ER3@@=@@PC0@@(@@E0@@,@@KS0@@[4],1)
 if @@T0@@(@@P0@@)==@@KS0@@[2] and @@ER3@@~=nil and @@ER3@@~=@@KS0@@[4] then @@FC0@@(51)end
 local function @@CFN0@@(_,@@K0@@)
  if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[61]])==@@KS0@@[2] then
   local @@OK0@@,@@CI2@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],3,@@KS0@@[15])
   if @@OK0@@ and @@T0@@(@@CI2@@)==@@KS0@@[1] and @@CI2@@[@@KS0@@[68]]~=nil and @@CI2@@[@@KS0@@[68]]~=@@CK0@@ then @@FC0@@(57)end
  elseif @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[62]])==@@KS0@@[2] then
   local @@OK0@@,@@CI2@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[15])
   local @@W20@@,@@S20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[16])
   if @@OK0@@ and @@W20@@ and @@CI2@@~=nil and @@CI2@@~=@@CK0@@ and @@S20@@~=nil and @@S20@@~=@@KS0@@[17] and @@S20@@~=@@KS0@@[19] then @@FC0@@(57)end
  end
  return @@K0@@
 end
 local @@CMT0@@={[@@KS0@@[56]]=@@CFN0@@}
 local @@CN0@@=@@SMT0@@({},@@CMT0@@)
 if @@CN0@@[719]~=719 or @@GMT0@@(@@CN0@@)~=@@CMT0@@ or @@GMT0@@(@@CN0@@)[@@KS0@@[56]]~=@@CFN0@@ then @@FC0@@(59)end
 if @@T0@@(@@RE0@@)==@@KS0@@[2] and (@@RE0@@({},{}) or not @@RE0@@(@@CN0@@,@@CN0@@)) then @@FC0@@(61)end
 local function @@MFN0@@(_,@@K0@@)
  if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[61]])==@@KS0@@[2] then
   local @@OK0@@,@@CI2@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],3,@@KS0@@[15])
   if @@OK0@@ and @@T0@@(@@CI2@@)==@@KS0@@[1] and @@CI2@@[@@KS0@@[68]]~=nil and @@CI2@@[@@KS0@@[68]]~=@@CK0@@ then @@FC0@@(62)end
  elseif @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[62]])==@@KS0@@[2] then
   local @@OK0@@,@@CI2@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[15])
   local @@W20@@,@@S20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[16])
   if @@OK0@@ and @@W20@@ and @@CI2@@~=nil and @@CI2@@~=@@CK0@@ and @@S20@@~=nil and @@S20@@~=@@KS0@@[17] and @@S20@@~=@@KS0@@[19] then @@FC0@@(62)end
  end
  return @@K0@@+1
 end
 local @@MMT0@@={[@@KS0@@[59]]=@@MFN0@@}
 local @@MC0@@=@@SMT0@@({},@@MMT0@@)
 if @@MC0@@(41)~=42 or @@GMT0@@(@@MC0@@)~=@@MMT0@@ or @@GMT0@@(@@MC0@@)[@@KS0@@[59]]~=@@MFN0@@ then @@FC0@@(63)end
 local @@EP0@@=@@PC0@@(@@E0@@,@@KS0@@[13],0)
 if @@EP0@@ then @@FC0@@(67)end
 if @@T0@@(@@CO0@@)==@@KS0@@[1] and @@T0@@(@@CO0@@[@@KS0@@[50]])==@@KS0@@[2] and @@T0@@(@@CO0@@[@@KS0@@[60]])==@@KS0@@[2] then
  local @@CT0@@=@@CO0@@[@@KS0@@[50]](function()end)
  if @@CO0@@[@@KS0@@[60]](@@CT0@@)~=@@KS0@@[14] then @@FC0@@(69)end
 end
 local @@ET0@@={}
 local @@EO0@@,@@EV0@@=@@PC0@@(@@E0@@,@@ET0@@)
 if @@EO0@@ or not @@RE0@@(@@EV0@@,@@ET0@@) then @@FC0@@(73)end
 local @@MO0@@,@@M1@@,@@M2@@,@@M3@@=@@PC0@@(function()return 11,nil,33 end)
 if not @@MO0@@ or @@M1@@~=11 or @@M2@@~=nil or @@M3@@~=33 then @@FC0@@(75)end
 if @@T0@@(@@XP0@@)==@@KS0@@[2] then
  local @@XO0@@,@@XV0@@=@@XP0@@(function()@@E0@@(@@ET0@@)end,function(@@XP1@@)return {@@XP1@@}end)
  if @@XO0@@ or @@T0@@(@@XV0@@)~=@@KS0@@[1] or not @@RE0@@(@@XV0@@[1],@@ET0@@) then @@FC0@@(77)end
  local @@XM0@@,@@X1@@,@@X2@@,@@X3@@=@@XP0@@(function()return 17,nil,53 end,function(@@XP1@@)return @@XP1@@ end)
  if not @@XM0@@ or @@X1@@~=17 or @@X2@@~=nil or @@X3@@~=53 then @@FC0@@(79)end
 end
 __DRAIN_2__
 local @@FNL0@@={}
 do
  local @@C0@@={@@P0@@,@@T0@@,@@E0@@,@@S0@@,@@TS0@@,@@BF0@@,@@CF0@@,@@SF0@@,@@GF0@@,@@FF0@@,@@CAT0@@,@@FLR0@@,@@SMT0@@,@@GMT0@@,@@RE0@@,@@RG0@@,@@RS1@@,@@LW0@@}
  for @@FI0@@=1,18 do
   if @@T0@@(@@C0@@[@@FI0@@])==@@KS0@@[2] then @@FNL0@@[#@@FNL0@@+1]=@@C0@@[@@FI0@@] end
  end
 end
 if @@T0@@(@@DM0@@)==@@KS0@@[2] then
  for @@FI0@@=1,#@@FNL0@@ do
   if @@PC0@@(@@DM0@@,@@FNL0@@[@@FI0@@]) then @@FC0@@(89)end
  end
 end
 local @@SC0@@,@@SS1@@
 if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[61]])==@@KS0@@[2] then
  local @@OK0@@,@@DI0@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],@@CK0@@,@@KS0@@[10])
  if @@OK0@@ and @@DI0@@ then
   if @@DI0@@[@@KS0@@[65]] and @@DI0@@[@@KS0@@[65]]~=@@KS0@@[11] and @@DI0@@[@@KS0@@[65]]~=@@KS0@@[12] then @@FC0@@(97)end
   if @@T0@@(@@DI0@@[@@KS0@@[66]])==@@KS0@@[9] and #@@DI0@@[@@KS0@@[66]]>0 then @@SC0@@=@@DI0@@[@@KS0@@[66]] end
   if @@T0@@(@@DI0@@[@@KS0@@[67]])==@@KS0@@[9] and #@@DI0@@[@@KS0@@[67]]>0 then @@SS1@@=@@DI0@@[@@KS0@@[67]] end
  end
  for @@FI0@@=1,#@@FNL0@@ do
   local @@FNC0@@=@@FNL0@@[@@FI0@@],@@OK0@@,@@DI0@@
   @@OK0@@,@@DI0@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],@@FNC0@@,@@KS0@@[10])
   if @@OK0@@ and @@DI0@@ and @@DI0@@[@@KS0@@[65]] and @@DI0@@[@@KS0@@[65]]~=@@KS0@@[19] then @@FC0@@(98)end
  end
  if @@T0@@(@@P0@@)==@@KS0@@[2] then
   @@PC0@@(function()local @@I20@@,@@I30@@=@@DBG0@@[@@KS0@@[61]](2,@@KS0@@[15]),@@DBG0@@[@@KS0@@[61]](3,@@KS0@@[15])if @@T0@@(@@I20@@)==@@KS0@@[1] and @@T0@@(@@I30@@)==@@KS0@@[1] and ((@@I20@@[@@KS0@@[68]]~=nil and @@I20@@[@@KS0@@[68]]~=@@P0@@) or (@@I30@@[@@KS0@@[68]]~=nil and @@I30@@[@@KS0@@[68]]~=@@CK0@@)) then @@FC0@@(101)end end)
  end
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   local @@OK0@@,@@DI0@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],@@XP0@@,@@KS0@@[10])
   if @@OK0@@ and @@DI0@@ and @@DI0@@[@@KS0@@[65]]==@@KS0@@[19] then
    @@XP0@@(function()local @@I20@@,@@I30@@=@@DBG0@@[@@KS0@@[61]](2,@@KS0@@[15]),@@DBG0@@[@@KS0@@[61]](3,@@KS0@@[15])if @@T0@@(@@I20@@)==@@KS0@@[1] and @@T0@@(@@I30@@)==@@KS0@@[1] and ((@@I20@@[@@KS0@@[68]]~=nil and @@I20@@[@@KS0@@[68]]~=@@XP0@@) or (@@I30@@[@@KS0@@[68]]~=nil and @@I30@@[@@KS0@@[68]]~=@@CK0@@)) then @@FC0@@(103)end end,function()end)
   end
  end
  @@GF0@@(@@KS0@@[18],@@KS0@@[18],function()local @@OK0@@,@@I20@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],3,@@KS0@@[15])local @@OK1@@,@@I30@@=@@PC0@@(@@DBG0@@[@@KS0@@[61]],4,@@KS0@@[15])if (@@OK0@@ and @@T0@@(@@I20@@)==@@KS0@@[1] and @@I20@@[@@KS0@@[68]]~=nil and @@I20@@[@@KS0@@[68]]~=@@GF0@@) or (@@OK1@@ and @@T0@@(@@I30@@)==@@KS0@@[1] and @@I30@@[@@KS0@@[68]]~=nil and @@I30@@[@@KS0@@[68]]~=@@CK0@@) then @@FC0@@(105)end return @@KS0@@[18]end)
  @@PC0@@(@@DBG0@@[@@KS0@@[61]],2,@@KS0@@[10])
 elseif @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[62]])==@@KS0@@[2] then
  for @@FI0@@=1,#@@FNL0@@ do
   local @@OK0@@,@@WS0@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],@@FNL0@@[@@FI0@@],@@KS0@@[16])
   if @@OK0@@ and @@WS0@@~=nil and @@WS0@@~=@@KS0@@[17] and @@WS0@@~=@@KS0@@[19] then @@FC0@@(99)end
  end
  if @@T0@@(@@P0@@)==@@KS0@@[2] then
   @@PC0@@(function()
    local @@OK0@@,@@I20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],2,@@KS0@@[15])
    local @@OK1@@,@@I30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[15])
    local @@W20@@,@@S20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],2,@@KS0@@[16])
    local @@W30@@,@@S30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[16])
    if (@@OK0@@ and @@W20@@ and @@I20@@~=nil and @@I20@@~=@@P0@@ and @@I20@@~=@@CK0@@ and @@S20@@~=nil and @@S20@@~=@@KS0@@[17] and @@S20@@~=@@KS0@@[19]) or (@@OK1@@ and @@W30@@ and @@I30@@~=nil and @@I30@@~=@@CK0@@ and @@I30@@~=@@P0@@ and @@S30@@~=nil and @@S30@@~=@@KS0@@[17] and @@S30@@~=@@KS0@@[19]) then @@FC0@@(101)end
   end)
  end
  if @@T0@@(@@XP0@@)==@@KS0@@[2] then
   local @@OK0@@,@@WS0@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],@@XP0@@,@@KS0@@[16])
   if @@OK0@@ and (@@WS0@@==@@KS0@@[17] or @@WS0@@==@@KS0@@[19]) then
    @@XP0@@(function()
     local @@OK0@@,@@I20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],2,@@KS0@@[15])
     local @@OK1@@,@@I30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[15])
     local @@W20@@,@@S20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],2,@@KS0@@[16])
     local @@W30@@,@@S30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[16])
     if (@@OK0@@ and @@W20@@ and @@I20@@~=nil and @@I20@@~=@@XP0@@ and @@I20@@~=@@CK0@@ and @@S20@@~=nil and @@S20@@~=@@KS0@@[17] and @@S20@@~=@@KS0@@[19]) or (@@OK1@@ and @@W30@@ and @@I30@@~=nil and @@I30@@~=@@CK0@@ and @@I30@@~=@@XP0@@ and @@S30@@~=nil and @@S30@@~=@@KS0@@[17] and @@S30@@~=@@KS0@@[19]) then @@FC0@@(103)end
    end,function()end)
   end
  end
  @@GF0@@(@@KS0@@[18],@@KS0@@[18],function()
   local @@OK0@@,@@I20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[15])
   local @@OK1@@,@@I30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],4,@@KS0@@[15])
   local @@W20@@,@@S20@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],3,@@KS0@@[16])
   local @@W30@@,@@S30@@=@@PC0@@(@@DBG0@@[@@KS0@@[62]],4,@@KS0@@[16])
   if (@@OK0@@ and @@W20@@ and @@I20@@~=nil and @@I20@@~=@@GF0@@ and @@I20@@~=@@CK0@@ and @@S20@@~=nil and @@S20@@~=@@KS0@@[17] and @@S20@@~=@@KS0@@[19]) or (@@OK1@@ and @@W30@@ and @@I30@@~=nil and @@I30@@~=@@CK0@@ and @@I30@@~=@@GF0@@ and @@S30@@~=nil and @@S30@@~=@@KS0@@[17] and @@S30@@~=@@KS0@@[19]) then @@FC0@@(105)end
   return @@KS0@@[18]
  end)
 end
 if @@DBG0@@ and @@T0@@(@@DBG0@@[@@KS0@@[64]])==@@KS0@@[2] and @@T0@@(@@LW0@@)==@@KS0@@[2] then
  local @@OK0@@,@@TR0@@=@@PC0@@(@@DBG0@@[@@KS0@@[64]],@@KS0@@[13],1)
  if @@OK0@@ and @@T0@@(@@TR0@@)==@@KS0@@[9] then
   local @@TL1@@=@@LW0@@(@@TR0@@)
   local function @@SP0@@(@@ST1@@,@@PN0@@)
    if @@T0@@(@@PN0@@)~=@@KS0@@[9] or #@@PN0@@==0 then return @@ST1@@ end
    local @@LP0@@=@@LW0@@(@@PN0@@)
    local @@SL1@@=#@@LP0@@
    local @@PI0@@=@@FF0@@(@@ST1@@,@@LP0@@,1,true)
    while @@PI0@@ do
     @@ST1@@=@@SF0@@(@@ST1@@,1,@@PI0@@-1)..@@SF0@@(@@ST1@@,@@PI0@@+@@SL1@@)
     @@PI0@@=@@FF0@@(@@ST1@@,@@LP0@@,1,true)
    end
    return @@ST1@@
   end
   @@TL1@@=@@SP0@@(@@SP0@@(@@TL1@@,@@SC0@@),@@SS1@@)
   local @@ND0@@=@@TRACE_NEEDLES@@
   for @@NI0@@=1,#@@ND0@@ do
    if @@FF0@@(@@TL1@@,@@ND0@@[@@NI0@@],1,true) then @@FC0@@(107+@@NI0@@) break end
   end
  end
 end
 __DRAIN_3__
 __ROBLOX_BODY__
 __DRAIN_4__
]=]

local ROBLOX_BODY_TMPL = [=[
 if @@T0@@(@@EG0@@)==@@KS0@@[1] then
  local @@GVF0@@=@@EG0@@[@@RK0@@[11]]
  if @@T0@@(@@GVF0@@)==@@KS0@@[2] then
   local @@OK0@@,@@GVT0@@=@@PC0@@(@@GVF0@@)
   if @@OK0@@ and @@T0@@(@@GVT0@@)==@@KS0@@[1] then
    if (@@GVT0@@[@@RK0@@[13]]~=nil and @@GVT0@@[@@RK0@@[13]]~=@@P0@@) or (@@GVT0@@[@@RK0@@[14]]~=nil and @@GVT0@@[@@RK0@@[14]]~=@@XP0@@) or (@@GVT0@@[@@RK0@@[15]]~=nil and @@GVT0@@[@@RK0@@[15]]~=@@E0@@) or (@@GVT0@@[@@RK0@@[16]]~=nil and @@GVT0@@[@@RK0@@[16]]~=@@T0@@) or (@@GVT0@@[@@RK0@@[17]]~=nil and @@GVT0@@[@@RK0@@[17]]~=@@SMT0@@) or (@@GVT0@@[@@RK0@@[18]]~=nil and @@GVT0@@[@@RK0@@[18]]~=@@GMT0@@) or (@@GVT0@@[@@RK0@@[19]]~=nil and @@GVT0@@[@@RK0@@[19]]~=@@RE0@@) then @@FC0@@(225) end
   end
  end
  if @@T0@@(@@RMF0@@)==@@KS0@@[2] then
   local @@OK0@@,@@RMT0@@=@@PC0@@(@@RMF0@@,@@CN0@@)
   if @@OK0@@ and (@@RMT0@@~=@@CMT0@@ or @@RMT0@@[@@KS0@@[56]]~=@@CFN0@@) then @@FC0@@(227) end
   local @@OK1@@,@@RMS0@@=@@PC0@@(@@RMF0@@,@@KS0@@[13])
   if @@OK1@@ and @@T0@@(@@RMS0@@)==@@KS0@@[1] and @@RMS0@@[@@KS0@@[56]]~=nil then
    local @@MI0@@=@@RMS0@@[@@KS0@@[56]]
    if @@MI0@@~=@@EG0@@[@@KS0@@[9]] and (@@T0@@(@@MI0@@)~=@@KS0@@[1] or @@MI0@@[@@KS0@@[33]]~=@@BF0@@ or @@MI0@@[@@KS0@@[34]]~=@@CF0@@ or @@MI0@@[@@KS0@@[35]]~=@@SF0@@ or @@MI0@@[@@KS0@@[37]]~=@@FF0@@) then @@FC0@@(228) end
   end
  end
  if @@T0@@(@@ILC@@)==@@KS0@@[2] then
   for @@HI0@@=1,#@@FNL0@@ do
    local @@HF0@@=@@FNL0@@[@@HI0@@]
    if @@T0@@(@@HF0@@)==@@KS0@@[2] then
     local @@OK0@@,@@RV0@@=@@PC0@@(@@ILC@@,@@HF0@@)
     if @@OK0@@ and @@RV0@@==true then @@FC0@@(213) end
    end
   end
  end
  if @@T0@@(@@ICC@@)==@@KS0@@[2] then
   for @@HI0@@=1,#@@FNL0@@ do
    local @@HF0@@=@@FNL0@@[@@HI0@@]
    if @@T0@@(@@HF0@@)==@@KS0@@[2] then
     local @@OK0@@,@@RV0@@=@@PC0@@(@@ICC@@,@@HF0@@)
     if @@OK0@@ and @@RV0@@==false then @@FC0@@(251) end
    end
   end
  end
 end
]=]

local KEYS = {
    "T0","E0","S0","TS0","P0","XP0","CO0","SL0","TL0","ML0","KS0","SS0","ST0","SM0","UNP0",
    "BF0","CF0","SF0","GF0","FF0","LW0","DM0","CAT0","FLR0","SMT0","GMT0","DBG0","PS0","SH0",
    "PK0","CC0","CB0","AG0","TH0","RS0","CK0","FC0","DL0","MV0","MI0","CN0","K0","SC0","SS1","DI0","TR0",
    "TL1","SP0","ST1","PN0","LP0","SL1","PI0","ND0","NI0","EG0","ILC","RV0","OK1","RV1","HNS","HI0","HF0","TE0","V0","RI0",
    "RT0","LF0","AT0","OK0","VL0","PR0","IR0","RE0","MC0","EP0","CT0",
    "DEC0","DT0","DK0","DO0","DI1","DM1","DL1","BO0","BL0","BI0","DW0","WV0","BJ0",
    "PF0","ER1","ER2","ER3","PFX","ET0","EO0","EV0","MO0","M1","M2","M3","XO0","XV0","XP1","XM0","X1","X2","X3",
    "CFN0","CMT0","MFN0","MMT0","CI2","FNL0","FI0","FNC0","UVK0","UVV0","UI0","WS0","I20","I30","W20","W30","S20","S30","RK0","GVF0","GVT0","RMF0","RMT0","RMS0",
    "RG0","RS1","SFE0","LS0","RP0","INS0","TUP0","CC1","CR1","CW1","GH0","GM0","GC0","EMT0","C0","RC0","ICC","PC0","UDM0","GMG0"
}

function Runtime.wrap(decoder, exports, options, ng, capscheck_export, poison_export, stdlib_exports)
    local retries = Runtime.validate(options)
    local use_checks = (options.RuntimeChecks == true)
    local use_roblox = (options.RobloxAntiTamper == true) or (options.SilentPoisoning == true)
    local use_poison = (options.SilentPoisoning == true)
    local prng = Seed.new(type(options.Seed) == "number" and options.Seed or 314159, "runtime")
    local base_k = prng:range(19, 231)
    local step_k = prng:range(1, 13) * 2 + 1
    local mul_k = prng:range(3, 127) * 2 + 1
    local inv_mul_k = mod_inv_256(mul_k)
    local map = {}
    for i = 1, #KEYS do
        local k = KEYS[i]
        map[k] = ng and ng() or ("_r_" .. k:lower())
    end
    if capscheck_export then
        map.CK0 = capscheck_export
    end
    if poison_export then
        map.PS0 = poison_export
    end
    local dec_name = map.DEC0
    local err_src = (options.NeutralErrors == true) and NEUTRAL_STRS or RAW_STRS
    map.ERR_PAYLOAD  = encode_str_expr(err_src.ERR_PAYLOAD,  dec_name, prng, base_k, step_k, mul_k)
    map.ERR_RUNTIME  = encode_str_expr(err_src.ERR_RUNTIME,  dec_name, prng, base_k, step_k, mul_k)
    map.ERR_NO_YIELD = encode_str_expr(err_src.ERR_NO_YIELD, dec_name, prng, base_k, step_k, mul_k)
    map.ERR_UNAVAIL  = encode_str_expr(err_src.ERR_UNAVAIL,  dec_name, prng, base_k, step_k, mul_k)

    local needles_shuffled = {}
    for i = 1, #RAW_NEEDLES do needles_shuffled[i] = RAW_NEEDLES[i] end
    prng:shuffle(needles_shuffled)
    map.TRACE_NEEDLES = encode_bank_expr(needles_shuffled, dec_name, prng, base_k, step_k, mul_k)

    -- HydroVm v5.9: Per-build Fisher-Yates shuffled KS0 packed as single 3-byte-word CBC stream
    local ks_perm = {}
    for i = 1, #RAW_KS do ks_perm[i] = i end
    prng:shuffle(ks_perm)
    local ks_map = {}
    local ks_ordered = {}
    for phys_idx = 1, #RAW_KS do
        local logical_idx = ks_perm[phys_idx]
        ks_map[logical_idx] = phys_idx
        ks_ordered[phys_idx] = RAW_KS[logical_idx]
    end
    map.KS_INIT = encode_bank_expr(ks_ordered, dec_name, prng, base_k, step_k, mul_k)

    -- Shuffle RK0 indices 1..22 (keeping pair 23..24 intact for the game metamethod loop)
    local rk_decl = ""
    local rk_map = {}
    if use_checks and use_roblox then
        local rk_perm = {}
        for i = 1, 22 do rk_perm[i] = i end
        prng:shuffle(rk_perm)
        rk_perm[23] = 23
        rk_perm[24] = 24
        local rk_ordered = {}
        for phys_idx = 1, #RAW_RBX do
            local logical_idx = rk_perm[phys_idx] or phys_idx
            rk_map[logical_idx] = phys_idx
            rk_ordered[phys_idx] = RAW_RBX[logical_idx]
        end
        rk_decl = "local " .. map.RK0 .. "=" .. encode_bank_expr(rk_ordered, dec_name, prng, base_k, step_k, mul_k)
    end

    local ck_body = ""
    local ps_init_stmt = ""
    if use_checks then
        ck_body = CK_BODY_TMPL
        local b1, b2, b3, b4 = prng:range(101, 999), prng:range(101, 999), prng:range(101, 999), prng:range(101, 999)
        local total_b = b1 + b2 + b3 + b4
        local fc_body = use_poison and "@@PF0@@=1 @@PS0@@=@@PS0@@+(@@DL0@@ or 137)" or "@@E0@@(@@ERR_RUNTIME@@,0)"
        ck_body = ck_body:gsub("__FC_BODY__", function() return fc_body end)
        ck_body = ck_body:gsub("__ROBLOX_FAST__", function() return use_roblox and ROBLOX_FAST_TMPL or "" end)
        ck_body = ck_body:gsub("__ROBLOX_BODY__", function() return use_roblox and ROBLOX_BODY_TMPL or "" end)
        if use_poison then
            ck_body = ck_body:gsub("__DRAIN_1__", "if not @@RC0@@ and @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b1 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_2__", "if not @@RC0@@ and @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b2 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_3__", "if not @@RC0@@ and @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b3 .. " end @@PF0@@=0")
            ck_body = ck_body:gsub("__DRAIN_4__", "if not @@RC0@@ and @@PF0@@==0 then @@PS0@@=@@PS0@@-" .. b4 .. " end @@PF0@@=0")
            ps_init_stmt = map.PS0 .. "=" .. tostring(2 * total_b) .. "\n"
        else
            ck_body = ck_body:gsub("__DRAIN_[1-4]__", "")
        end
    end

    local prelude = PRELUDE_TMPL
    prelude = prelude:gsub("__RK_DECL__", function() return rk_decl end)
    prelude = prelude:gsub("__CK_BODY__", function() return ck_body end)
    prelude = prelude:gsub("@@KS0@@%[(%d+)%]", function(idx) return "@@KS0@@[" .. tostring(ks_map[tonumber(idx)] or tonumber(idx)) .. "]" end)
    prelude = prelude:gsub("@@RK0@@%[(%d+)%]", function(idx) return "@@RK0@@[" .. tostring(rk_map[tonumber(idx)] or tonumber(idx)) .. "]" end)
    prelude = prelude:gsub("__BK__", tostring(base_k))
    prelude = prelude:gsub("__SK__", tostring(step_k))
    prelude = prelude:gsub("__IM__", tostring(inv_mul_k))
    prelude = prelude:gsub("@@([A-Z0-9_]+)@@", function(k) return map[k] or ("@@" .. k .. "@@") end)
    local ir0 = map.IR0
    decoder = decoder:gsub("@@ERR_PAYLOAD@@", function() return map.ERR_PAYLOAD end)

    local all_ret = {}
    local all_bind = {}
    for i = 1, #exports do
        all_ret[i] = exports[i]
        all_bind[i] = exports[i]
    end
    if type(stdlib_exports) == "table" then
        local stdlib_map = {
            CF  = map.CF0,
            CAT = map.CAT0,
            BF  = map.BF0,
            FLR = map.FLR0,
            UNP = map.UNP0,
            SEL = map.S0,
            TS  = map.TS0,
            RG  = map.RG0,
            RS  = map.RS1,
            RE  = map.RE0,
            T   = map.T0,
            E   = map.E0,
            P   = map.PC0,
            XP  = map.XP0,
        }
        for i = 1, #STDLIB_EXPORT_ORDER do
            local sk = STDLIB_EXPORT_ORDER[i]
            local bind_name = stdlib_exports[sk]
            if bind_name then
                all_ret[#all_ret + 1] = stdlib_map[sk]
                all_bind[#all_bind + 1] = bind_name
            end
        end
    end

    return prelude .. "\nlocal " .. ir0 .. "=" .. map.RI0 .. "(function()\n" .. ps_init_stmt .. map.CK0 .. "()\n" .. decoder ..
        "\n" .. map.CK0 .. "()\nreturn {" .. table.concat(all_ret, ",") .. "}\nend," .. retries .. ")\nlocal " ..
        table.concat(all_bind, ",") .. "=" .. map.UNP0 .. "(" .. ir0 .. ",1," .. #all_bind .. ")\n" .. ir0 .. "=nil\n",
        map.ERR_PAYLOAD
end

return Runtime
