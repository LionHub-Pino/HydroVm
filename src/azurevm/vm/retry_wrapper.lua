-- Clean-room SafeRetryWrapper for AzureVM (HydroVm v5.9)
-- Replays VM payload on failure without leaking internal branding, marker strings,
-- or duplicate string.char / table.concat / string.byte stdlib tells.
-- Pure Lua 5.1 / LuaJIT compatible (zero Prometheus, zero loadstring)

local Seed = require("azurevm.frontend.seed")

local RetryWrapper = {}

function RetryWrapper.validate(count)
    if type(count) ~= "number" or count ~= math.floor(count) or count < 0 or count > 100 then
        error("Retry count must be an integer between 0 and 100", 2)
    end
end

local PRIME_MODS = { 31, 37, 41 }
local DECOY_POOL = "ghmqvwz3456789ABCDFGHJKLMNPQSVWXYZ"
local RAW_STRINGS = {
    "type", "error", "select", "unpack", "table",
    "xpcall", "pcall", "function", "E_RT_01", "E_RT_02", "#",
}

local function mod_inv(a, m)
    for x = 1, m - 1 do
        if (a * x) % m == 1 then return x end
    end
    return 1
end

function RetryWrapper.wrap(source, count, is_compact, seed_val)
    if type(source) ~= "string" then
        error("Source must be a string", 2)
    end
    count = count or 3
    RetryWrapper.validate(count)
    if count == 0 then
        return source
    end

    local attempts = count + 1
    local compact = (is_compact == true) or (not source:find("[\r\n]"))

    local header, body = nil, source
    local l_hdr, _, l_rest = source:match("^(%-%-%[(=*)%[.-%]%2%])%s*(.*)$")
    if l_hdr then
        header = l_hdr
        body = l_rest
    else
        local s_hdr, s_rest = source:match("^(%-%-[^\r\n]*)[\r\n]+(.*)$")
        if s_hdr then
            header = s_hdr
            body = s_rest
        end
    end

    local body_flat = body:gsub("[\r\n]+", " ")
    local base_seed = (type(seed_val) == "number" and seed_val == seed_val and seed_val >= Seed.MIN and seed_val <= Seed.MAX and seed_val % 1 == 0)
        and seed_val or 918273
    local prng = Seed.new(base_seed, "retry")

    local _ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
    local _ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    local _KW = {
        ["and"]=1,["break"]=1,["do"]=1,["else"]=1,["elseif"]=1,["end"]=1,["false"]=1,
        ["for"]=1,["function"]=1,["goto"]=1,["if"]=1,["in"]=1,["local"]=1,["nil"]=1,
        ["not"]=1,["or"]=1,["repeat"]=1,["return"]=1,["then"]=1,["true"]=1,["until"]=1,
        ["while"]=1,["_G"]=1,["_ENV"]=1,
    }
    local used = {}
    local function rvar()
        while true do
            local len = prng:range(2, 5)
            local buf = {}
            local p0 = prng:range(1, #_ALPHA)
            buf[1] = _ALPHA:sub(p0, p0)
            for j = 2, len do
                local pj = prng:range(1, #_ALNUM)
                buf[j] = _ALNUM:sub(pj, pj)
            end
            local id = table.concat(buf)
            if not _KW[id] and not used[id] then
                used[id] = true
                return id
            end
        end
    end

    -- Build per-seed shuffled prime-modulus alphabet LUT (zero string.char/byte/concat)
    local alpha_chars = {}
    local seen = {}
    for _, s in ipairs(RAW_STRINGS) do
        for i = 1, #s do
            local ch = s:sub(i, i)
            if not seen[ch] then
                seen[ch] = true
                alpha_chars[#alpha_chars + 1] = ch
            end
        end
    end
    local mod_m = PRIME_MODS[prng:range(1, #PRIME_MODS)]
    local decoys = {}
    for i = 1, #DECOY_POOL do
        local ch = DECOY_POOL:sub(i, i)
        if not seen[ch] then
            decoys[#decoys + 1] = ch
        end
    end
    prng:shuffle(decoys)
    local d_idx = 1
    while #alpha_chars < mod_m do
        alpha_chars[#alpha_chars + 1] = decoys[d_idx]
        d_idx = d_idx + 1
    end
    prng:shuffle(alpha_chars)
    local char_idx = {}
    local alpha_lits = {}
    for i = 1, mod_m do
        local ch = alpha_chars[i]
        char_idx[ch] = i - 1
        alpha_lits[i] = '"' .. ch .. '"'
    end

    local base_k = prng:range(1, mod_m - 1)
    local step_k = prng:range(1, mod_m - 1)
    local mul_k = prng:range(1, math.floor((mod_m - 3) / 2)) * 2 + 1
    local inv_mul_k = mod_inv(mul_k, mod_m)

    local _al, _dec, _w_in, _l_in, _k_in, _o_in, _pr_in, _i_in, _v_in, _p_in =
        rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar()

    local function enc_str(s)
        local k_off = prng:range(1, mod_m - 1)
        local prev = (k_off + base_k) % mod_m
        local w = 0
        local pwr = 1
        for i = 1, #s do
            local p = char_idx[s:sub(i, i)]
            local c = (p * mul_k + prev + i * step_k + base_k) % mod_m
            w = w + c * pwr
            pwr = pwr * mod_m
            prev = (prev + c + p) % mod_m
        end
        return string.format('%s(%.0f,%d,%d)', _dec, w, #s, k_off)
    end

    local dec_decl = string.format(
        'local %s={%s}local function %s(%s,%s,%s)local %s,%s="",(%s+%d)%%%d for %s=1,%s do local %s=%s%%%d %s=(%s-%s)/%d local %s=((%s-%s-%s*%d-%d)*%d)%%%d %s=%s..%s[%s+1]%s=(%s+%s+%s)%%%d end return %s end',
        _al, table.concat(alpha_lits, ","),
        _dec, _w_in, _l_in, _k_in,
        _o_in, _pr_in, _k_in, base_k, mod_m,
        _i_in, _l_in,
        _v_in, _w_in, mod_m,
        _w_in, _w_in, _v_in, mod_m,
        _p_in, _v_in, _pr_in, _i_in, step_k, base_k, inv_mul_k, mod_m,
        _o_in, _o_in, _al, _p_in,
        _pr_in, _pr_in, _v_in, _p_in, mod_m,
        _o_in
    )

    local _env_v, _tp, _err, _sel, _sh, _unp, _xc, _pc, _pck, _a, _b, _last, _try, _call, _res, _fn_p, _eh =
        rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar(), rvar()
    local sf_v, su_v, se_v = rvar(), rvar(), rvar()

    local bind_unp = string.format('local %s=%s[%s]or(%s[%s]and %s[%s][%s])', _unp, _env_v, enc_str("unpack"), _env_v, enc_str("table"), _env_v, enc_str("table"), enc_str("unpack"))
    local bind_xp  = string.format('local %s,%s=%s[%s],%s[%s]', _xc, _pc, _env_v, enc_str("xpcall"), _env_v, enc_str("pcall"))
    local binds_tail = prng:bool() and (bind_unp .. " " .. bind_xp) or (bind_xp .. " " .. bind_unp)

    local chk_unp = string.format('if %s(%s)~=%s then %s(%s,0)end', _tp, _unp, sf_v, _err, su_v)
    local chk_xp  = string.format('if %s(%s)~=%s and %s(%s)~=%s then %s(%s,0)end', _tp, _xc, sf_v, _tp, _pc, sf_v, _err, se_v)
    local checks = prng:bool() and (chk_unp .. " " .. chk_xp) or (chk_xp .. " " .. chk_unp)

    local eh_mode = prng:range(1, 2)
    local eh_decl = ""
    local eh_ref
    if eh_mode == 1 then
        eh_ref = string.format('function(%s)return %s end', _fn_p, _fn_p)
    else
        eh_decl = string.format('local function %s(%s)return %s end ', _eh, _fn_p, _fn_p)
        eh_ref = _eh
    end

    local iter_body = string.format(
        'local function %s()return %s(%s(%s,1,%s.n))end local %s if %s(%s)==%s then %s=%s(%s(%s,%s))else %s=%s(%s(%s))end if %s[1]then return %s(%s,2,%s.n)end %s=%s[2]',
        _call, _b, _unp, _a, _a,
        _res,
        _tp, _xc, sf_v,
        _res, _pck, _xc, _call, eh_ref,
        _res, _pck, _pc, _call,
        _res, _unp, _res, _res,
        _last, _res
    )

    local loop_mode = prng:range(1, 3)
    local loop_code
    if loop_mode == 1 then
        loop_code = string.format('for %s=1,%d do %s end', _try, attempts, iter_body)
    elseif loop_mode == 2 then
        loop_code = string.format('local %s=0 while %s<%d do %s=%s+1 %s end', _try, _try, attempts, _try, _try, iter_body)
    else
        loop_code = string.format('local %s=%d repeat %s %s=%s-1 until %s<=0', _try, attempts, iter_body, _try, _try, _try)
    end

    local wrapped = string.format(
        'return(function(...)%s local %s=(getfenv and getfenv())or _ENV or _G local %s,%s,%s=%s[%s],%s[%s],%s[%s] local %s=%s %s local %s,%s,%s=%s,%s,%s %s local function %s(...)return{n=%s(%s,...),...}end local %s=%s(...)local function %s(...) %s end %slocal %s %s %s(%s,0)end)(...);',
        dec_decl, _env_v,
        _tp, _err, _sel, _env_v, enc_str("type"), _env_v, enc_str("error"), _env_v, enc_str("select"),
        _sh, enc_str("#"),
        binds_tail,
        sf_v, su_v, se_v, enc_str("function"), enc_str("E_RT_02"), enc_str("E_RT_01"),
        checks,
        _pck, _sel, _sh,
        _a, _pck,
        _b, body_flat,
        eh_decl, _last,
        loop_code,
        _err, _last
    )

    if compact then
        local out = header and (header .. " " .. wrapped) or wrapped
        return out:gsub("[\r\n]+", "")
    else
        if header then
            return header .. "\n\n" .. wrapped
        else
            return wrapped
        end
    end
end

return RetryWrapper
