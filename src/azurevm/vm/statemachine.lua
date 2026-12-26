-- HydroVm v5.9: Coupled State-Machine + Path Accumulator + 3-Round CBC S-Box + True CBC String Factory + Ephemeral Ring Cache + Uniform Register Shift + Child Fast-Path Checks (sUNC/Potassium Clean)
-- Zero bytecode stream, zero Base85 blob, zero central constant pool, zero dtbl opcode map.
-- AST pipeline design inspired by Prometheus (by levno-710).
-- Pure Lua 5.1 / LuaJIT / Luau compatible (zero bit/bit32, zero loadstring).

local Seed    = require("azurevm.frontend.seed")
local Runtime = require("azurevm.vm.runtime")

local StateMachine = {}

local SUB_OPS = {
    EQ = 1, LT = 2, LE = 3,
    ADD = 4, SUB = 5, MUL = 6, DIV = 7, MOD = 8, POW = 9,
}

local _ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
local _ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
local _LUA_KW = {
    ["and"]=1,["break"]=1,["do"]=1,["else"]=1,["elseif"]=1,["end"]=1,["false"]=1,
    ["for"]=1,["function"]=1,["goto"]=1,["if"]=1,["in"]=1,["local"]=1,["nil"]=1,
    ["not"]=1,["or"]=1,["repeat"]=1,["return"]=1,["then"]=1,["true"]=1,["until"]=1,
    ["while"]=1,["_G"]=1,["_ENV"]=1,
}

local function build_safe_header(header_text, compact)
    if not header_text or header_text == "" then
        header_text = "This file was protected using HydroVm v5.9 [Protected]"
    end
    local safe_hdr = header_text:gsub("[\r\n]+", " ")
    if compact then
        local eq = "==="
        while safe_hdr:find("]" .. eq .. "]", 1, true) do
            eq = eq .. "="
        end
        return "--[" .. eq .. "[" .. safe_hdr .. "]" .. eq .. "]"
    else
        return "-- " .. safe_hdr
    end
end

-- Mixed-case base-52 identifier mangler (eliminates ^[avs]\d+ signature tells)
local function make_name_gen(prng)
    local used = {
        _G = true, _ENV = true,
        MF = true, TC = true, SB = true, UN = true,
        PK = true, RG = true, SG = true, GF = true, TS = true,
    }
    local al_n, an_n = #_ALPHA, #_ALNUM
    return function()
        while true do
            local len = prng:range(2, 5)
            local p0 = prng:range(1, al_n)
            local buf = { _ALPHA:sub(p0, p0) }
            for j = 2, len do
                local pj = prng:range(1, an_n)
                buf[j] = _ALNUM:sub(pj, pj)
            end
            local id = table.concat(buf)
            if not _LUA_KW[id] and not used[id] then
                used[id] = true
                return id
            end
        end
    end
end

-- Compact Lua 5.1 / LuaJIT / Luau safe string packing via precomputed 256-entry LUT
local PACK_BYTE_LUT = {}
for b = 0, 255 do
    if b >= 32 and b <= 126 and b ~= 34 and b ~= 92 then
        PACK_BYTE_LUT[b] = string.char(b)
    else
        PACK_BYTE_LUT[b] = string.format("\\%03d", b)
    end
end
local function pack_bytes(s)
    local slen = #s
    local out = { '"' }
    for i = 1, slen do
        out[i + 1] = PACK_BYTE_LUT[s:byte(i)]
    end
    out[slen + 2] = '"'
    return table.concat(out)
end

local function mod_inv_256(a)
    for x = 1, 255, 2 do
        if (a * x) % 256 == 1 then return x end
    end
    return 1
end

-- Encode an integer literal relative to live `st_var`, `acc_var`, and the 3-round S-Box.
local function enc_int_coupled(n, sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn)
    if n ~= n or n == math.huge or n == -math.huge then
        if n ~= n then return "(0/0)" end
        return (n > 0) and "(1/0)" or "(-1/0)"
    end
    if n ~= math.floor(n) or math.abs(n) > 67108864 then
        return string.format("%.17g", n)
    end
    local mode = prng:range(1, 13)
    local m = prng:range(131, 499)
    if mode == 1 then
        local off = prng:range(1, 254)
        local sv = sbox_info.tbl[(sid + acc_val + off) % 256]
        local delta = n - sv
        if delta >= 0 then
            return string.format("(%s[(%s+%s+%d)%%256]+%d)", sbox_info.var, st_var, acc_var, off, delta)
        else
            return string.format("(%s[(%s+%s+%d)%%256]-%d)", sbox_info.var, st_var, acc_var, off, -delta)
        end
    elseif mode == 2 then
        local off = prng:range(1, 251)
        local sv = sbox_info.tbl[(acc_val + off) % 256]
        local base = sv + (sid % m)
        local delta = n - base
        if delta >= 0 then
            return string.format("(%s[(%s+%d)%%256]+(%s%%%d)+%d)", sbox_info.var, acc_var, off, st_var, m, delta)
        else
            return string.format("(%s[(%s+%d)%%256]+(%s%%%d)-%d)", sbox_info.var, acc_var, off, st_var, m, -delta)
        end
    elseif mode == 3 then
        local d = prng:range(3, 19)
        local k = math.floor(sid / d) % m
        local sv = sbox_info.tbl[acc_val % 256]
        local delta = n - (k + sv)
        if delta >= 0 then
            return string.format("(%s(%s/%d)%%%d+%s[%s%%256]+%d)", mf_fn, st_var, d, m, sbox_info.var, acc_var, delta)
        else
            return string.format("(%s(%s/%d)%%%d+%s[%s%%256]-%d)", mf_fn, st_var, d, m, sbox_info.var, acc_var, -delta)
        end
    elseif mode == 4 then
        local mul = prng:range(3, 13)
        local base = ((sid + acc_val) % m) * mul
        local delta = n - base
        if delta >= 0 then
            return string.format("(((%s+%s)%%%d)*%d+%d)", st_var, acc_var, m, mul, delta)
        else
            return string.format("(((%s+%s)%%%d)*%d-%d)", st_var, acc_var, m, mul, -delta)
        end
    elseif mode == 5 then
        local off = prng:range(5, 240)
        local sv = sbox_info.tbl[(sid * 3 + off) % 256]
        local delta = n - (sv - (acc_val % m))
        if delta >= 0 then
            return string.format("(%s[(%s*3+%d)%%256]-(%s%%%d)+%d)", sbox_info.var, st_var, off, acc_var, m, delta)
        else
            return string.format("(%s[(%s*3+%d)%%256]-(%s%%%d)-%d)", sbox_info.var, st_var, off, acc_var, m, -delta)
        end
    elseif mode == 6 then
        local off = prng:range(1, 251)
        local s1 = sbox_info.tbl[(sid + off) % 256]
        local s2 = sbox_info.tbl[(s1 + acc_val) % 256]
        local delta = n - s2
        if delta >= 0 then
            return string.format("(%s[(%s[(%s+%d)%%256]+%s)%%256]+%d)", sbox_info.var, sbox_info.var, st_var, off, acc_var, delta)
        else
            return string.format("(%s[(%s[(%s+%d)%%256]+%s)%%256]-%d)", sbox_info.var, sbox_info.var, st_var, off, acc_var, -delta)
        end
    elseif mode == 7 then
        local pmod = prng:range(13, 47)
        local r0 = sid % pmod
        local quad = r0 * r0
        local sv = sbox_info.tbl[(acc_val + r0) % 256]
        local delta = n - (quad + sv)
        if delta >= 0 then
            return string.format("((%s%%%d)^2+%s[(%s+%s%%%d)%%256]+%d)", st_var, pmod, sbox_info.var, acc_var, st_var, pmod, delta)
        else
            return string.format("((%s%%%d)^2+%s[(%s+%s%%%d)%%256]-%d)", st_var, pmod, sbox_info.var, acc_var, st_var, pmod, -delta)
        end
    elseif mode == 9 then
        local o1, o2 = prng:range(1, 249), prng:range(1, 249)
        local om = prng:range(1, 15) * 2 + 1
        local s1 = sbox_info.tbl[(sid + o1) % 256]
        local s2 = sbox_info.tbl[(acc_val + o2) % 256]
        local sv = sbox_info.tbl[(s1 * om + s2) % 256]
        local delta = n - sv
        if delta >= 0 then
            return string.format("(%s[(%s[(%s+%d)%%256]*%d+%s[(%s+%d)%%256])%%256]+%d)", sbox_info.var, sbox_info.var, st_var, o1, om, sbox_info.var, acc_var, o2, delta)
        else
            return string.format("(%s[(%s[(%s+%d)%%256]*%d+%s[(%s+%d)%%256])%%256]-%d)", sbox_info.var, sbox_info.var, st_var, o1, om, sbox_info.var, acc_var, o2, -delta)
        end
    elseif mode == 10 then
        local p1 = prng:range(11, 41)
        local om = prng:range(1, 7) * 2 + 1
        local o1 = prng:range(3, 247)
        local r0 = acc_val % p1
        local base = (r0 * r0) + sbox_info.tbl[(sid * om + o1) % 256]
        local delta = n - base
        if delta >= 0 then
            return string.format("((%s%%%d)^2+%s[(%s*%d+%d)%%256]+%d)", acc_var, p1, sbox_info.var, st_var, om, o1, delta)
        else
            return string.format("((%s%%%d)^2+%s[(%s*%d+%d)%%256]-%d)", acc_var, p1, sbox_info.var, st_var, om, o1, -delta)
        end
    elseif mode == 11 then
        local o1 = prng:range(2, 245)
        local a1, b1 = prng:range(2, 13), prng:range(3, 17)
        local base = ((sid % m) * a1 + (acc_val % m) * b1 + sbox_info.tbl[(sid + acc_val + o1) % 256]) % m
        local delta = n - base
        if delta >= 0 then
            return string.format("((((%s%%%d)*%d+(%s%%%d)*%d+%s[(%s+%s+%d)%%256])%%%d)+%d)", st_var, m, a1, acc_var, m, b1, sbox_info.var, st_var, acc_var, o1, m, delta)
        else
            return string.format("((((%s%%%d)*%d+(%s%%%d)*%d+%s[(%s+%s+%d)%%256])%%%d)-%d)", st_var, m, a1, acc_var, m, b1, sbox_info.var, st_var, acc_var, o1, m, -delta)
        end
    elseif mode == 12 then
        -- Non-additive coupled odd-multiplier modular residue (exact in IEEE-754 double for |n| <= 2^26)
        local off = prng:range(1, 251)
        local odd_m = prng:range(3, 63) * 2 + 1
        local abs_n = math.abs(n)
        local mod_n = abs_n + prng:range(257, 4093)
        local sv = sbox_info.tbl[(sid + acc_val + off) % 256]
        local lhs = (sv + acc_val) * odd_m
        local d = (abs_n - lhs) % mod_n
        local expr = string.format("((%s[(%s+%s+%d)%%256]+%s)*%d+%d)%%%d", sbox_info.var, st_var, acc_var, off, acc_var, odd_m, d, mod_n)
        return (n >= 0) and ("(" .. expr .. ")") or ("(-(" .. expr .. "))")
    elseif mode == 13 then
        -- Non-additive multiplicative S-Box x accumulator modular residue
        local off1, off2 = prng:range(1, 250), prng:range(1, 250)
        local om = prng:range(3, 31) * 2 + 1
        local m_sub = prng:range(131, 997)
        local abs_n = math.abs(n)
        local mod_n = abs_n + prng:range(313, 8191)
        local s1 = sbox_info.tbl[(sid + off1) % 256]
        local s2 = sbox_info.tbl[(acc_val + off2) % 256]
        local lhs = ((sid % m_sub) + s1) * ((acc_val % m_sub) + s2 + om)
        local d = (abs_n - lhs) % mod_n
        local expr = string.format("(((%s%%%d+%s[(%s+%d)%%256])*(%s%%%d+%s[(%s+%d)%%256]+%d)+%d)%%%d)", st_var, m_sub, sbox_info.var, st_var, off1, acc_var, m_sub, sbox_info.var, acc_var, off2, om, d, mod_n)
        return (n >= 0) and ("(" .. expr .. ")") or ("(-(" .. expr .. "))")
    else
        local off1 = prng:range(1, 250)
        local off2 = prng:range(1, 250)
        local mul = prng:range(2, 7)
        local s1 = sbox_info.tbl[(sid + off1) % 256]
        local s2 = sbox_info.tbl[(acc_val + off2) % 256]
        local base = s1 * mul + s2
        local delta = n - base
        if delta >= 0 then
            return string.format("(%s[(%s+%d)%%256]*%d+%s[(%s+%d)%%256]+%d)", sbox_info.var, st_var, off1, mul, sbox_info.var, acc_var, off2, delta)
        else
            return string.format("(%s[(%s+%d)%%256]*%d+%s[(%s+%d)%%256]-%d)", sbox_info.var, st_var, off1, mul, sbox_info.var, acc_var, off2, -delta)
        end
    end
end

-- Build 4 real + 4 structurally identical decoy CBC string decoders with odd-multiplier
-- mod-inverse chaining, optional 8-slot ephemeral ring cache (slots 1..8 keys, 9..16 vals,
-- slot 17 cursor; zero [0] tells), S-Box coupling, and zero plaintext stdlib names.
local function build_str_factory(prng, ng, vtab_v, sbox_info, al, ephemeral)
    local mf_v = ng()
    local sb_v = sbox_info.var
    local sb_tbl = sbox_info.tbl
    local al_sb, al_tc, al_mf = al.SB, al.TC, al.MF
    local c = {}
    local used_k = {}
    for i = 1, 4 do
        local idx
        repeat idx = prng:range(11, 99991) until not used_k[idx]
        used_k[idx] = true
        local mul = prng:range(3, 127) * 2 + 1
        c[i] = {
            a = prng:range(7, 113) * 2 + 1,
            b = prng:range(5, 97) * 2 + 1,
            m = mul,
            im = mod_inv_256(mul),
            idx = idx,
        }
    end

    local function memo_snippets(mm, id, res, q)
        if ephemeral then
            return string.format("for %s=1,8 do if %s[%s]==%s then return %s[%s+8]end end", q, mm, q, id, mm, q),
                   string.format("local %s=((%s[17] or 0)%%8)+1 %s[17]=%s %s[%s]=%s %s[%s+8]=%s return %s", q, mm, mm, q, mm, q, id, mm, q, res, res)
        end
        return string.format("local %s=%s[%s]if %s~=nil then return %s end", q, mm, id, q, q),
               string.format("%s[%s]=%s return %s", mm, id, res, res)
    end

    local function emit_cbc_method(kind, idx, ma, mb, mim, lm)
        local mm, id, ps, st, ac, nn, o, pv, i, cb, pb, k = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
        local q = ng()
        local mchk, mput = memo_snippets(mm, id, k, q)
        if kind == 1 then
            return string.format(
                "%s[%d]=function(%s,%s,%s,%s,%s,%s)%s %s={}local %s=(%s+%s+%s*%d+%d)%%256 for %s=1,#%s do local %s=(%s+%s[(%s+%s+%s*%d)%%256]+%s*%s*%d+%s)%%256 local %s=%s(%s,%s)local %s=((%s-%s)*%d)%%256 %s[%s]=%s[%s]%s=(%s*2+%s+%s*2)%%256 end local %s=%s(%s)%s end",
                mf_v, idx, mm, id, ps, st, ac, nn, mchk, o,
                pv, nn, st, ac, ma, mb,
                i, ps, k, pv, sb_v, pv, st, i, ma, i, i, mb, nn,
                cb, al_sb, ps, i, pb, cb, k, mim,
                o, i, vtab_v, pb, pv, pv, cb, pb,
                k, al_tc, o, mput
            )
        elseif kind == 2 then
            local ln = ng()
            return string.format(
                "%s[%d]=function(%s,%s,%s,%s,%s,%s)%s %s={}local %s=#%s local %s=(%s+(%s%%251)+%s+%d)%%256 for %s=%s,1,-1 do local %s=(%s+%s[(%s+%s+%s*3)%%256]+(%s%%199)+%s*%d)%%256 local %s=%s(%s,%s)local %s=((%s-%s)*%d)%%256 %s[%s]=%s[%s]%s=(%s*2+%s+%s*2)%%256 end local %s=%s(%s)%s end",
                mf_v, idx, mm, id, ps, st, ac, nn, mchk, o,
                ln, ps, pv, nn, st, ac, mb,
                i, ln, k, pv, sb_v, pv, ac, i, st, i, ma,
                cb, al_sb, ps, i, pb, cb, k, mim,
                o, i, vtab_v, pb, pv, pv, cb, pb,
                k, al_tc, o, mput
            )
        elseif kind == 3 then
            local rs = ng()
            return string.format(
                "%s[%d]=function(%s,%s,%s,%s,%s,%s)%s %s={}local %s=(%s+%s+%s)%%4294967296 local %s=(%s+%d)%%256 for %s=1,#%s do %s=(%s*%d+%s+%s[(%s+%s)%%256]+%s+%s)%%4294967296 local %s=%s(%s/65536)%%256 local %s=%s(%s,%s)local %s=((%s-%s-%s)*%d)%%256 %s[%s]=%s[%s]%s=(%s*2+%s+%s*2)%%256 end local %s=%s(%s)%s end",
                mf_v, idx, mm, id, ps, st, ac, nn, mchk, o,
                rs, st, ac, nn, pv, nn, mb,
                i, ps, rs, rs, lm, nn, sb_v, pv, i, pv, i,
                k, al_mf, rs, cb, al_sb, ps, i, pb, cb, k, pv, mim,
                o, i, vtab_v, pb, pv, pv, cb, pb,
                k, al_tc, o, mput
            )
        else
            return string.format(
                "%s[%d]=function(%s,%s,%s,%s,%s,%s)%s %s={}local %s=(%s+%s*3+%s+%d)%%256 for %s=1,#%s do local %s=(%s+%s[(%s+%s+%s+%s)%%256]+%s*%d+(%s%%251)+%d)%%256 local %s=%s(%s,%s)local %s=((%s-%s)*%d)%%256 %s[%s]=%s[%s]%s=(%s*2+%s+%s*2)%%256 end local %s=%s(%s)%s end",
                mf_v, idx, mm, id, ps, st, ac, nn, mchk, o,
                pv, nn, st, ac, ma,
                i, ps, k, pv, sb_v, st, ac, pv, i, i, ma, nn, mb,
                cb, al_sb, ps, i, pb, cb, k, mim,
                o, i, vtab_v, pb, pv, pv, cb, pb,
                k, al_tc, o, mput
            )
        end
    end

    local parts = { string.format("local %s={}", mf_v) }
    c[3].lm = prng:range(257, 4093) * 2 + 1
    for i = 1, 4 do
        parts[#parts + 1] = emit_cbc_method(i, c[i].idx, c[i].a, c[i].b, c[i].im, c[i].lm)
    end
    for d = 1, 4 do
        local fidx
        repeat fidx = prng:range(11, 99991) until not used_k[fidx]
        used_k[fidx] = true
        local fmul = prng:range(3, 127) * 2 + 1
        local fa, fb = prng:range(7, 127) * 2 + 1, prng:range(3, 97) * 2 + 1
        local flm = prng:range(257, 4093) * 2 + 1
        parts[#parts + 1] = emit_cbc_method(d, fidx, fa, fb, mod_inv_256(fmul), flm)
    end

    local function encode_str_call(str_val, sid, st_var, acc_val, acc_var, memo_v, str_id)
        if str_val == "" then return '""' end
        local kind = prng:range(1, 4)
        local cfg = c[kind]
        local nonce = prng:range(1, 999999)
        local slen = #str_val
        local raw_buf = {}
        if kind == 1 then
            local pv = (nonce + sid + acc_val * cfg.a + cfg.b) % 256
            for i = 1, slen do
                local pb = str_val:byte(i)
                local k = (pv + sb_tbl[(pv + sid + i * cfg.a) % 256] + i * i * cfg.b + nonce) % 256
                local cb = (pb * cfg.m + k) % 256
                raw_buf[i] = string.char(cb)
                pv = (pv * 2 + cb + pb * 2) % 256
            end
        elseif kind == 2 then
            local pv = (nonce + (sid % 251) + acc_val + cfg.b) % 256
            for i = slen, 1, -1 do
                local pb = str_val:byte(i)
                local k = (pv + sb_tbl[(pv + acc_val + i * 3) % 256] + (sid % 199) + i * cfg.a) % 256
                local cb = (pb * cfg.m + k) % 256
                raw_buf[i] = string.char(cb)
                pv = (pv * 2 + cb + pb * 2) % 256
            end
        elseif kind == 3 then
            local rs = (sid + acc_val + nonce) % 4294967296
            local pv = (nonce + cfg.b) % 256
            for i = 1, slen do
                local pb = str_val:byte(i)
                rs = (rs * cfg.lm + nonce + sb_tbl[(pv + i) % 256] + pv + i) % 4294967296
                local ks = math.floor(rs / 65536) % 256
                local cb = (pb * cfg.m + ks + pv) % 256
                raw_buf[i] = string.char(cb)
                pv = (pv * 2 + cb + pb * 2) % 256
            end
        else
            local pv = (nonce + sid * 3 + acc_val + cfg.a) % 256
            for i = 1, slen do
                local pb = str_val:byte(i)
                local k = (pv + sb_tbl[(sid + acc_val + pv + i) % 256] + i * cfg.a + (nonce % 251) + cfg.b) % 256
                local cb = (pb * cfg.m + k) % 256
                raw_buf[i] = string.char(cb)
                pv = (pv * 2 + cb + pb * 2) % 256
            end
        end
        return string.format(
            "%s[%s](%s,%d,%s,%s,%s,%s)",
            mf_v,
            enc_int_coupled(cfg.idx, sid, st_var, acc_val, acc_var, prng, sbox_info, al_mf),
            memo_v,
            str_id,
            pack_bytes(table.concat(raw_buf)),
            st_var,
            acc_var,
            enc_int_coupled(nonce, sid, st_var, acc_val, acc_var, prng, sbox_info, al_mf)
        )
    end

    local reg_methods = {}
    for i = 2, #parts do reg_methods[#reg_methods + 1] = parts[i] end
    prng:shuffle(reg_methods)
    parts = { parts[1] }
    for i = 1, #reg_methods do parts[#parts + 1] = reg_methods[i] end
    return table.concat(parts, " "), encode_str_call, mf_v
end

-- Identify basic block start PCs for a prototype, splitting oversized straight-line blocks for LuaJIT.
local function find_block_starts(proto)
    local insns = proto.instructions
    local n = #insns
    local starts = { [1] = true }
    if n == 0 then return { 1 } end

    local function mark(pc)
        if pc >= 1 and pc <= n then starts[pc] = true end
    end

    for pc = 1, n do
        local inst = insns[pc]
        local op = inst.op
        if op == "JMP" or op == "FORPREP" or op == "FORLOOP" or op == "COMPARE_JMP" then
            mark(pc + 1 + (inst.sbx or 0))
            mark(pc + 1)
        elseif op == "LOADBOOL" then
            if (inst.c or 0) ~= 0 then
                mark(pc + 2)
                mark(pc + 1)
            end
        elseif op == "EQ" or op == "LT" or op == "LE" or op == "TEST" or op == "TESTSET" or op == "TFORLOOP" then
            mark(pc + 1)
            mark(pc + 2)
        elseif op == "RETURN" or op == "TAILCALL" or op == "MOVE_RETURN" then
            mark(pc + 1)
        end
    end

    local MAX_BLK_INSNS = 20
    local cur_len = 0
    for pc = 1, n do
        if starts[pc] then
            cur_len = 1
        else
            cur_len = cur_len + 1
            if cur_len > MAX_BLK_INSNS then
                local prev_op = insns[pc - 1].op
                if prev_op ~= "EQ" and prev_op ~= "LT" and prev_op ~= "LE"
                   and prev_op ~= "TEST" and prev_op ~= "TESTSET" and prev_op ~= "TFORLOOP" then
                    starts[pc] = true
                    cur_len = 1
                end
            end
        end
    end

    local list = {}
    for pc = 1, n do
        if starts[pc] then list[#list + 1] = pc end
    end
    return list
end

-- Emit coupled transition updating BOTH `st_var` and path-accumulator `acc_var` via S-Box.
local ACC_MULS = { 3, 5, 7, 11, 13 }
local function coupled_transition(from_sid, to_sid, from_acc, to_acc, st_var, acc_var, prng, sbox_info)
    local mode = prng:range(1, 4)
    local sb_v, sb_t = sbox_info.var, sbox_info.tbl
    local st_expr
    if mode == 1 then
        local off = prng:range(1, 254)
        local sv = sb_t[(from_sid + from_acc + off) % 256]
        local d = to_sid - sv
        if d >= 0 then
            st_expr = string.format("(%s[(%s+%s+%d)%%256]+%d)", sb_v, st_var, acc_var, off, d)
        else
            st_expr = string.format("(%s[(%s+%s+%d)%%256]-%d)", sb_v, st_var, acc_var, off, -d)
        end
    elseif mode == 2 then
        local off = prng:range(1, 250)
        local om = prng:range(3, 17) * 2 + 1
        local m = prng:range(131, 997)
        local sv = sb_t[(from_sid * om + from_acc + off) % 256]
        local base = sv + (from_sid % m) + (from_acc % 251)
        local d = to_sid - base
        if d >= 0 then
            st_expr = string.format("(%s[(%s*%d+%s+%d)%%256]+(%s%%%d)+(%s%%251)+%d)", sb_v, st_var, om, acc_var, off, st_var, m, acc_var, d)
        else
            st_expr = string.format("(%s[(%s*%d+%s+%d)%%256]+(%s%%%d)+(%s%%251)-%d)", sb_v, st_var, om, acc_var, off, st_var, m, acc_var, -d)
        end
    elseif mode == 3 then
        local o1, o2 = prng:range(1, 250), prng:range(1, 250)
        local p = prng:range(17, 67)
        local mul = prng:range(3, 19)
        local s1 = sb_t[(from_sid + o1) % 256]
        local s2 = sb_t[(from_acc + o2) % 256]
        local base = ((s1 + (from_sid % p)) * mul) + s2
        local d = to_sid - base
        if d >= 0 then
            st_expr = string.format("(((%s[(%s+%d)%%256]+(%s%%%d))*%d)+%s[(%s+%d)%%256]+%d)", sb_v, st_var, o1, st_var, p, mul, sb_v, acc_var, o2, d)
        else
            st_expr = string.format("(((%s[(%s+%d)%%256]+(%s%%%d))*%d)+%s[(%s+%d)%%256]-%d)", sb_v, st_var, o1, st_var, p, mul, sb_v, acc_var, o2, -d)
        end
    else
        local o1, o2 = prng:range(1, 250), prng:range(1, 250)
        local s1 = sb_t[(from_sid + o1) % 256]
        local s2 = sb_t[(s1 + from_acc + o2) % 256]
        local d = to_sid - s2
        if d >= 0 then
            st_expr = string.format("(%s[(%s[(%s+%d)%%256]+%s+%d)%%256]+%d)", sb_v, sb_v, st_var, o1, acc_var, o2, d)
        else
            st_expr = string.format("(%s[(%s[(%s+%d)%%256]+%s+%d)%%256]-%d)", sb_v, sb_v, st_var, o1, acc_var, o2, -d)
        end
    end
    local pm = ACC_MULS[prng:range(1, #ACC_MULS)]
    local d_acc = (to_acc - ((from_acc * pm + sb_t[(from_sid + from_acc) % 256]) % 65536)) % 65536
    return string.format("%s,%s=%s,(%s*%d+%s[(%s+%s)%%256]+%d)%%65536", st_var, acc_var, st_expr, acc_var, pm, sb_v, st_var, acc_var, d_acc)
end

local function proto_has_loop(insns)
    for pc = 1, #insns do
        local inst = insns[pc]
        local op = inst.op
        if op == "FORLOOP" or op == "TFORLOOP" then
            return true
        elseif (op == "JMP" or op == "COMPARE_JMP") and (inst.sbx or 0) < 0 then
            return true
        end
    end
    return false
end

-- Build a dynamic S-Box + st + acc opaque predicate (immune to static regex folding).
local function make_state_predicate(sid, acc_val, st_var, acc_var, prng, sbox_info)
    local kind = prng:range(1, 4)
    local sb_v = sbox_info.var
    local sb_t = sbox_info.tbl
    if kind == 1 then
        local off = prng:range(1, 250)
        local expect = sb_t[(sid + acc_val + off) % 256]
        return string.format("(%s[(%s+%s+%d)%%256]==%d)", sb_v, st_var, acc_var, off, expect)
    elseif kind == 2 then
        local off = prng:range(3, 240)
        local m = prng:range(17, 193)
        local k = prng:range(7, 97)
        local expect = (sb_t[(acc_val + off) % 256] + (sid % m)) % k
        return string.format("((%s[(%s+%d)%%256]+(%s%%%d))%%%d==%d)", sb_v, acc_var, off, st_var, m, k, expect)
    elseif kind == 3 then
        local off = prng:range(5, 233)
        local m = prng:range(19, 179)
        local k = prng:range(13, 83)
        local expect = (sb_t[(sid * 3 + acc_val + off) % 256] + (sid % m)) % k
        return string.format("((%s[(%s*3+%s+%d)%%256]+(%s%%%d))%%%d==%d)", sb_v, st_var, acc_var, off, st_var, m, k, expect)
    else
        local off1 = prng:range(1, 240)
        local off2 = prng:range(1, 240)
        local k = prng:range(11, 89)
        local expect = (sb_t[(sid + acc_val + off1) % 256] + sb_t[(sid * 5 + off2) % 256]) % k
        return string.format("((%s[(%s+%s+%d)%%256]+%s[(%s*5+%d)%%256])%%%d==%d)", sb_v, st_var, acc_var, off1, sb_v, st_var, off2, k, expect)
    end
end

-- Build a balanced O(log N) binary-search dispatcher (or hybrid BST + nested chunks).
local function build_hybrid_dispatch(states, st_var, ng, hybrid, lo_bound, hi_bound, is_chunked, end_expr)
    if not lo_bound then
        table.sort(states, function(a, b) return a.sid < b.sid end)
        lo_bound = 1
        hi_bound = #states
    end
    local function rec(lo, hi)
        if lo == hi then
            return states[lo].body
        end
        if hybrid and (hi - lo) >= 3 and (hi - lo) <= 6 then
            local parts = {}
            for k = lo, hi do
                local kw = (k == lo) and "if " or "elseif "
                parts[#parts + 1] = string.format("%s%s==%d then %s", kw, st_var, states[k].sid, states[k].body)
            end
            parts[#parts + 1] = is_chunked and string.format("else %s=%s return end", st_var, end_expr) or "else break end"
            return table.concat(parts, " ")
        end
        local mid_i = math.floor((lo + hi) / 2)
        local split_val = math.floor((states[mid_i].sid + states[mid_i + 1].sid) / 2) + 1
        return string.format("if %s<%d then %s else %s end", st_var, split_val, rec(lo, mid_i), rec(mid_i + 1, hi))
    end
    return rec(lo_bound, hi_bound)
end

-- Generate a plausible decoy state body with randomized threshold, diversified terminal action
-- (masked exit, decoy redirect, or silent accumulator corruption), and shifted register indices.
local function make_decoy_body(R_v, st_var, acc_var, bad_v, end_sid, sid, acc_val, next_sid, next_acc, decoy_sid, decoy_acc, r_off, max_stack, encode_str_call, prng, ng, sbox_info, memo_v, next_str_id, mf_fn, full_str)
    local tr = coupled_transition(sid, next_sid, acc_val, next_acc, st_var, acc_var, prng, sbox_info)
    local bad_lim = enc_int_coupled(prng:range(3, 9), sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn)
    local term_kind = prng:range(1, 3)
    local term_action
    if term_kind == 1 then
        term_action = string.format("%s=%s", st_var, enc_int_coupled(end_sid, sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn))
    elseif term_kind == 2 and decoy_sid then
        term_action = coupled_transition(sid, decoy_sid, acc_val, decoy_acc or next_acc, st_var, acc_var, prng, sbox_info)
    else
        local corrupt = enc_int_coupled(prng:range(257, 32749), sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn)
        term_action = string.format("%s=(%s+%s)%%65536 %s", acc_var, acc_var, corrupt, tr)
    end
    local guard_tr = string.format("%s=%s+1 if %s>=%s then %s else %s end", bad_v, bad_v, bad_v, bad_lim, term_action, tr)
    local dr1 = r_off + prng:range(0, max_stack)
    local dr2 = r_off + prng:range(0, max_stack)
    if full_str then
        local kind = prng:range(1, 3)
        if kind == 1 then
            local fake_s = {}
            local flen = prng:range(6, 14)
            for i = 1, flen do fake_s[i] = string.char(prng:range(65, 90)) end
            local tmp = ng()
            return string.format("local %s=%s %s[%d]=%s %s", tmp, encode_str_call(table.concat(fake_s), sid, st_var, acc_val, acc_var, memo_v, next_str_id()), R_v, dr1, tmp, guard_tr)
        elseif kind == 2 then
            local t = ng()
            local k = encode_str_call("k_" .. tostring(prng:range(10, 99)), sid, st_var, acc_val, acc_var, memo_v, next_str_id())
            return string.format("local %s=%s[%d] if %s~=nil then %s[%d]=%s end %s", t, R_v, dr1, t, R_v, dr2, k, guard_tr)
        end
    end
    local kind = prng:range(1, 3)
    if kind == 1 then
        local a, b = prng:range(2, 99), prng:range(11, 250)
        return string.format("local %s=%s %s[%d]=%s %s", ng(), enc_int_coupled(a + b, sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn), R_v, dr1, enc_int_coupled(a * b, sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn), guard_tr)
    elseif kind == 2 then
        local v = enc_int_coupled(prng:range(1, 50000), sid, st_var, acc_val, acc_var, prng, sbox_info, mf_fn)
        return string.format("%s[%d]=%s %s", R_v, dr1, v, guard_tr)
    else
        local t = ng()
        return string.format("local %s=%s[%d] %s[%d]=%s %s", t, R_v, dr1, R_v, dr2, t, guard_tr)
    end
end

local function emit_proto_fn(proto, proto_fn_names, encode_str_call, helpers, prng, ng, opts, is_root)
    local insns = proto.instructions
    local n = #insns
    local block_starts = find_block_starts(proto)
    local pc_to_blk = {}
    local blk_ranges = {}
    for bi, start_pc in ipairs(block_starts) do
        local end_pc = (bi < #block_starts) and (block_starts[bi + 1] - 1) or n
        blk_ranges[bi] = { start_pc = start_pc, end_pc = end_pc }
        for pc = start_pc, end_pc do
            pc_to_blk[pc] = bi
        end
    end

    local used_sid = {}
    local function alloc_sid()
        local s
        repeat s = prng:range(10000, 15000000) until not used_sid[s]
        used_sid[s] = true
        return s
    end
    local function alloc_acc()
        return prng:range(101, 65499)
    end

    local blk_sids, blk_accs = {}, {}
    for bi = 1, #blk_ranges do
        blk_sids[bi] = alloc_sid()
        blk_accs[bi] = alloc_acc()
    end
    local end_sid = alloc_sid()
    local end_acc = alloc_acc()
    local r_off = prng:range(3, 48)
    local max_stack = math.max(proto.max_stack or 2, 2)
    local function rr(idx) return idx + r_off end

    local R_v, st_var, acc_v, bad_v, memo_v = ng(), ng(), ng(), ng(), ng()
    local top_v, vargs_v, iuvs_v, fenv_v, kh_v, gv_v = ng(), ng(), ng(), ng(), ng(), ng()
    local sbox_info = helpers.sbox_info
    local al = helpers.aliases
    local al_mf, al_pk, al_un, al_rg, al_sg, al_gf, al_ts, al_sb = al.MF, al.PK, al.UN, al.RG, al.SG, al.GF, al.TS, al.SB
    local guv_v, suv_v, cuv_v, ouv_v = helpers.guv, helpers.suv, helpers.cuv, helpers.ouv

    local end_expr
    do
        local eform = prng:range(1, 3)
        if eform == 1 then
            local ek = prng:range(1013, 99991)
            end_expr = string.format("(%d-%d)", end_sid + ek, ek)
        elseif eform == 2 then
            local ek = prng:range(1013, end_sid - 101)
            end_expr = string.format("(%d+%d)", end_sid - ek, ek)
        else
            local eidx = prng:range(1, 255)
            local esv = sbox_info.tbl[eidx]
            local ed = end_sid - esv
            end_expr = (ed >= 0)
                and string.format("(%s[%d]+%d)", sbox_info.var, eidx, ed)
                or string.format("(%s[%d]-%d)", sbox_info.var, eidx, -ed)
        end
    end

    local needs_uv_mgmt = false
    for pc = 1, n do
        local op = insns[pc].op
        if op == "CLOSURE" or op == "CLOSE" then
            needs_uv_mgmt = true
            break
        end
    end
    local ouvs_v = needs_uv_mgmt and ng() or nil
    local olist_v = needs_uv_mgmt and ng() or nil
    local close_stmt = needs_uv_mgmt and string.format("%s(%s,%s,0)", cuv_v, olist_v, ouvs_v) or ""
    local memo_clear = (opts.EphemeralStrings == true) and (memo_v .. "=nil ") or ""

    local decoy_n = (#blk_ranges <= 2) and 2 or math.max(3, math.min(20, math.floor(#blk_ranges * (opts.DecoyDensity or 1.0) * 0.5) + 2))
    local decoy_sids, decoy_accs = {}, {}
    for di = 1, decoy_n do
        decoy_sids[di] = alloc_sid()
        decoy_accs[di] = alloc_acc()
    end
    local is_chunked = (#blk_ranges + decoy_n > 14) or ((n + decoy_n) > 90)
    local ret_flag_v = is_chunked and ng() or nil
    local ret_vals_v = is_chunked and ng() or nil

    local str_counter = 0
    local function next_str_id()
        str_counter = str_counter + 1
        return str_counter
    end

    local function const_expr(k_idx, sid, acc_val)
        local c = proto.constants[k_idx + 1]
        if not c or c.kind == "nil" then return "nil" end
        if c.kind == "bool" then return c.val and "true" or "false" end
        if c.kind == "num" then
            if c.is_neg_zero or (c.val == 0 and 1 / c.val == -math.huge) then
                return "(1/(-1/0))"
            end
            return enc_int_coupled(c.val, sid, st_var, acc_val, acc_v, prng, sbox_info, al_mf)
        end
        if c.kind == "str" then
            return encode_str_call(c.val or "", sid, st_var, acc_val, acc_v, memo_v, next_str_id())
        end
        return "nil"
    end

    local function rk_expr(is_const, idx, sid, acc_val)
        if is_const then return const_expr(idx, sid, acc_val) end
        return string.format("%s[%d]", R_v, rr(idx))
    end

    local function g_lookup(kexpr)
        if opts.HardcodeGlobals ~= false then
            return string.format("((%s and %s(%s,%s)) or %s[%s] or %s(%s,%s) or %s[%s])", fenv_v, al_rg, fenv_v, kexpr, al_sg, kexpr, al_rg, gv_v, kexpr, gv_v, kexpr)
        end
        return string.format("((%s and %s(%s,%s)) or %s(%s,%s) or %s[%s])", fenv_v, al_rg, fenv_v, kexpr, al_rg, gv_v, kexpr, gv_v, kexpr)
    end

    local function target_of_pc(pc)
        local bi = pc_to_blk[pc]
        if bi then return blk_sids[bi], blk_accs[bi] end
        return end_sid, end_acc
    end

    local function tr_to_pc(from_sid, from_acc, pc)
        local ts, ta = target_of_pc(pc)
        return coupled_transition(from_sid, ts, from_acc, ta, st_var, acc_v, prng, sbox_info)
    end

    local states = {}
    for bi, rng in ipairs(blk_ranges) do
        local sid = blk_sids[bi]
        local acc_val = blk_accs[bi]
        local stmts = {}
        local terminated = false
        local pc = rng.start_pc
        while pc <= rng.end_pc do
            local inst = insns[pc]
            local op = inst.op
            local a, b, c = inst.a or 0, inst.b or 0, inst.c or 0
            local kb, kc = inst.kb, inst.kc
            local bx, sbx = inst.bx or 0, inst.sbx or 0

            if op == "MOVE" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]", R_v, rr(a), R_v, rr(b))
            elseif op == "LOADK" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s", R_v, rr(a), const_expr(bx, sid, acc_val))
            elseif op == "LOADBOOL" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s", R_v, rr(a), (b ~= 0) and "true" or "false")
                if c ~= 0 then
                    stmts[#stmts + 1] = tr_to_pc(sid, acc_val, pc + 2)
                    terminated = true
                    break
                end
            elseif op == "LOADNIL" then
                local lv = ng()
                stmts[#stmts + 1] = string.format("do for %s=%d,%d do %s[%s]=nil end end", lv, rr(a), rr(b), R_v, lv)
            elseif op == "GETUPVAL" then
                local u = ng()
                stmts[#stmts + 1] = string.format("local %s=%s[%d] %s[%d]=%s and %s(%s)", u, iuvs_v, b + 1, R_v, rr(a), u, guv_v, u)
            elseif op == "SETUPVAL" then
                local u = ng()
                stmts[#stmts + 1] = string.format("local %s=%s[%d] if %s then %s(%s,%s[%d]) end", u, iuvs_v, b + 1, u, suv_v, u, R_v, rr(a))
            elseif op == "GETGLOBAL" then
                local kv = ng()
                stmts[#stmts + 1] = string.format("do local %s=%s %s[%d]=%s end", kv, const_expr(bx, sid, acc_val), R_v, rr(a), g_lookup(kv))
            elseif op == "SETGLOBAL" then
                stmts[#stmts + 1] = string.format("%s[%s]=%s[%d]", gv_v, const_expr(bx, sid, acc_val), R_v, rr(a))
            elseif op == "NEWTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d]={}", R_v, rr(a))
            elseif op == "GETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d][%s]", R_v, rr(a), R_v, rr(b), rk_expr(kc, c, sid, acc_val))
            elseif op == "SETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d][%s]=%s", R_v, rr(a), rk_expr(kb, b, sid, acc_val), rk_expr(kc, c, sid, acc_val))
            elseif op == "SELF" then
                local o = ng()
                local k = rk_expr(kc, c, sid, acc_val)
                stmts[#stmts + 1] = string.format("do local %s=%s[%d] %s[%d]=%s %s[%d]=%s[%s] end", o, R_v, rr(b), R_v, rr(a + 1), o, R_v, rr(a), o, k)
            elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" or op == "POW" then
                local sym = ({ ADD = "+", SUB = "-", MUL = "*", DIV = "/", MOD = "%", POW = "^" })[op]
                stmts[#stmts + 1] = string.format("%s[%d]=(%s%s%s)", R_v, rr(a), rk_expr(kb, b, sid, acc_val), sym, rk_expr(kc, c, sid, acc_val))
            elseif op == "UNM" then
                stmts[#stmts + 1] = string.format("%s[%d]=-%s[%d]", R_v, rr(a), R_v, rr(b))
            elseif op == "NOT" then
                stmts[#stmts + 1] = string.format("%s[%d]=not %s[%d]", R_v, rr(a), R_v, rr(b))
            elseif op == "LEN" then
                stmts[#stmts + 1] = string.format("%s[%d]=#%s[%d]", R_v, rr(a), R_v, rr(b))
            elseif op == "CONCAT" then
                local sv, lv = ng(), ng()
                stmts[#stmts + 1] = string.format("do local %s=%s[%d] for %s=%d,%d,-1 do %s=%s[%s]..%s end %s[%d]=%s end", sv, R_v, rr(c), lv, rr(c - 1), rr(b), sv, R_v, lv, sv, R_v, rr(a), sv)
            elseif op == "JMP" then
                stmts[#stmts + 1] = tr_to_pc(sid, acc_val, pc + 1 + sbx)
                terminated = true
                break
            elseif op == "EQ" or op == "LT" or op == "LE" then
                local sym = ({ EQ = "==", LT = "<", LE = "<=" })[op]
                stmts[#stmts + 1] = string.format(
                    "if (%s%s%s)~=%s then %s else %s end",
                    rk_expr(kb, b, sid, acc_val), sym, rk_expr(kc, c, sid, acc_val),
                    (a ~= 0) and "true" or "false",
                    tr_to_pc(sid, acc_val, pc + 2),
                    tr_to_pc(sid, acc_val, pc + 1)
                )
                terminated = true
                break
            elseif op == "TEST" then
                stmts[#stmts + 1] = string.format(
                    "if (%s[%d]==nil or %s[%d]==false)==%s then %s else %s end",
                    R_v, rr(a), R_v, rr(a), (c ~= 0) and "true" or "false",
                    tr_to_pc(sid, acc_val, pc + 2),
                    tr_to_pc(sid, acc_val, pc + 1)
                )
                terminated = true
                break
            elseif op == "TESTSET" then
                stmts[#stmts + 1] = string.format(
                    "if (%s[%d]==nil or %s[%d]==false)==%s then %s else %s[%d]=%s[%d] %s end",
                    R_v, rr(b), R_v, rr(b), (c ~= 0) and "true" or "false",
                    tr_to_pc(sid, acc_val, pc + 2),
                    R_v, rr(a), R_v, rr(b),
                    tr_to_pc(sid, acc_val, pc + 1)
                )
                terminated = true
                break
            elseif op == "CALL" then
                local av, nv, rv, lv = ng(), ng(), ng(), ng()
                local ra = rr(a)
                local na_expr = (b == 0) and string.format("(%s-%d)", top_v, ra) or tostring(b - 1)
                local post = (c == 0)
                    and string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, ra, rv, lv, rv, R_v, ra, lv, rv, lv)
                    or string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, c - 1, R_v, ra, lv, rv, lv)
                stmts[#stmts + 1] = string.format("do local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end local %s=%s(%s[%d](%s(%s,1,%s))) %s end", av, nv, na_expr, lv, nv, av, lv, R_v, ra, lv, rv, al_pk, R_v, ra, al_un, av, nv, post)
            elseif op == "TAILCALL" then
                local av, nv, lv = ng(), ng(), ng()
                local ra = rr(a)
                local na_expr = (b == 0) and string.format("(%s-%d)", top_v, ra) or tostring(b - 1)
                if is_chunked then
                    stmts[#stmts + 1] = string.format("do local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end %s %s%s=true %s=%s(%s[%d](%s(%s,1,%s))) %s=%s return end", av, nv, na_expr, lv, nv, av, lv, R_v, ra, lv, close_stmt, memo_clear, ret_flag_v, ret_vals_v, al_pk, R_v, ra, al_un, av, nv, st_var, end_expr)
                else
                    stmts[#stmts + 1] = string.format("local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end %s %sreturn %s[%d](%s(%s,1,%s))", av, nv, na_expr, lv, nv, av, lv, R_v, ra, lv, close_stmt, memo_clear, R_v, ra, al_un, av, nv)
                end
                terminated = true
                break
            elseif op == "RETURN" then
                if b == 0 then
                    local rv, ri, lv = ng(), ng(), ng()
                    if is_chunked then
                        stmts[#stmts + 1] = string.format("do %s local %s={} local %s=0 for %s=%d,%s do %s=%s+1 %s[%s]=%s[%s] end %s.n=%s %s%s=true %s=%s %s=%s return end", close_stmt, rv, ri, lv, rr(a), top_v, ri, ri, rv, ri, R_v, lv, rv, ri, memo_clear, ret_flag_v, ret_vals_v, rv, st_var, end_expr)
                    else
                        stmts[#stmts + 1] = string.format("%s local %s={} local %s=0 for %s=%d,%s do %s=%s+1 %s[%s]=%s[%s] end %sreturn %s(%s,1,%s)", close_stmt, rv, ri, lv, rr(a), top_v, ri, ri, rv, ri, R_v, lv, memo_clear, al_un, rv, ri)
                    end
                elseif b == 1 then
                    if is_chunked then
                        stmts[#stmts + 1] = string.format("%s %s%s=true %s={n=0} %s=%s return", close_stmt, memo_clear, ret_flag_v, ret_vals_v, st_var, end_expr)
                    else
                        stmts[#stmts + 1] = string.format("%s %sreturn", close_stmt, memo_clear)
                    end
                else
                    local rv, ri, lv = ng(), ng(), ng()
                    if is_chunked then
                        stmts[#stmts + 1] = string.format("do %s local %s={} local %s=0 for %s=%d,%d do %s=%s+1 %s[%s]=%s[%s] end %s.n=%s %s%s=true %s=%s %s=%s return end", close_stmt, rv, ri, lv, rr(a), rr(a + b - 2), ri, ri, rv, ri, R_v, lv, rv, ri, memo_clear, ret_flag_v, ret_vals_v, rv, st_var, end_expr)
                    else
                        stmts[#stmts + 1] = string.format("%s local %s={} local %s=0 for %s=%d,%d do %s=%s+1 %s[%s]=%s[%s] end %sreturn %s(%s,1,%s)", close_stmt, rv, ri, lv, rr(a), rr(a + b - 2), ri, ri, rv, ri, R_v, lv, memo_clear, al_un, rv, ri)
                    end
                end
                terminated = true
                break
            elseif op == "FORPREP" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]-%s[%d] %s", R_v, rr(a), R_v, rr(a), R_v, rr(a + 2), tr_to_pc(sid, acc_val, pc + 1 + sbx))
                terminated = true
                break
            elseif op == "FORLOOP" then
                local stp, ix, lm = ng(), ng(), ng()
                stmts[#stmts + 1] = string.format(
                    "local %s=%s[%d] local %s=%s[%d]+%s local %s=%s[%d] %s[%d]=%s if (%s>0 and %s<=%s) or (%s<=0 and %s>=%s) then %s[%d]=%s %s else %s end",
                    stp, R_v, rr(a + 2), ix, R_v, rr(a), stp, lm, R_v, rr(a + 1), R_v, rr(a), ix,
                    stp, ix, lm, stp, ix, lm,
                    R_v, rr(a + 3), ix, tr_to_pc(sid, acc_val, pc + 1 + sbx),
                    tr_to_pc(sid, acc_val, pc + 1)
                )
                terminated = true
                break
            elseif op == "TFORLOOP" then
                local gv, stv, inv, rv, lv = ng(), ng(), ng(), ng(), ng()
                stmts[#stmts + 1] = string.format(
                    "local %s,%s,%s=%s[%d],%s[%d],%s[%d] local %s=%s(%s(%s,%s)) for %s=1,%d do %s[%d+%s]=%s[%s] end if %s[%d]~=nil then %s[%d]=%s[%d] %s else %s end",
                    gv, stv, inv, R_v, rr(a), R_v, rr(a + 1), R_v, rr(a + 2),
                    rv, al_pk, gv, stv, inv, lv, c, R_v, rr(a + 2), lv, rv, lv,
                    R_v, rr(a + 3), R_v, rr(a + 2), R_v, rr(a + 3),
                    tr_to_pc(sid, acc_val, pc + 1),
                    tr_to_pc(sid, acc_val, pc + 2)
                )
                terminated = true
                break
            elseif op == "SETLIST" then
                local cnt, off, tv, lv = ng(), ng(), ng(), ng()
                local ra = rr(a)
                local cnt_expr = (b == 0) and string.format("(%s-%d)", top_v, ra) or tostring(b)
                stmts[#stmts + 1] = string.format("do local %s=%s local %s=%d local %s=%s[%d] for %s=1,%s do %s[%s+%s]=%s[%d+%s] end end", cnt, cnt_expr, off, (c - 1) * 50, tv, R_v, ra, lv, cnt, tv, off, lv, R_v, ra, lv)
            elseif op == "CLOSE" then
                stmts[#stmts + 1] = string.format("%s(%s,%s,%d)", cuv_v, olist_v, ouvs_v, rr(a))
            elseif op == "CLOSURE" then
                local cid = proto.children[bx + 1]
                local child_p = helpers.protos_by_id[cid]
                local cuvs = ng()
                local uv_inits = {}
                for ui = 1, #child_p.upvals do
                    local ud = child_p.upvals[ui]
                    if ud.in_stack then
                        uv_inits[#uv_inits + 1] = string.format("%s(%s,%s,%s,%d)", ouv_v, olist_v, ouvs_v, R_v, rr(ud.idx))
                    else
                        uv_inits[#uv_inits + 1] = string.format("%s[%d]", iuvs_v, ud.idx + 1)
                    end
                end
                if child_p.enc_key_hash or (child_p.enc_key_cfg and child_p.enc_key_cfg.hash) then
                    local cfg = child_p.enc_key_cfg
                    local h_init = (cfg and cfg.init) or 216613626
                    local h_mul  = (cfg and cfg.mul)  or 65599
                    local h_bm   = (cfg and cfg.bm)   or 131
                    local h_im   = (cfg and cfg.im)   or 17
                    local h_mod  = (cfg and cfg.mod)  or 2147483647
                    local ksv, khv, kiv = ng(), ng(), ng()
                    stmts[#stmts + 1] = string.format(
                        "do local %s={%s} local %s=%s(%s[%d]) local %s=%.0f for %s=1,#%s do %s=(%s*%.0f+%s(%s,%s)*%.0f+%s*%.0f)%%%.0f end %s[%d]=function(...) return %s(%s,%s and %s(1),%s,...) end end",
                        cuvs, table.concat(uv_inits, ","), ksv, al_ts, R_v, rr(c), khv, h_init, kiv, ksv, khv, khv, h_mul, al_sb, ksv, kiv, h_bm, kiv, h_im, h_mod, R_v, rr(a), proto_fn_names[cid], cuvs, al_gf, al_gf, khv
                    )
                else
                    local dkh = enc_int_coupled(prng:range(101, 999999), sid, st_var, acc_val, acc_v, prng, sbox_info, al_mf)
                    stmts[#stmts + 1] = string.format(
                        "do local %s={%s} %s[%d]=function(...) return %s(%s,%s and %s(1),%s,...) end end",
                        cuvs, table.concat(uv_inits, ","), R_v, rr(a), proto_fn_names[cid], cuvs, al_gf, al_gf, dkh
                    )
                end
            elseif op == "VARARG" then
                local nv, lv = ng(), ng()
                local ra = rr(a)
                local np = proto.num_params or 0
                if b == 0 then
                    stmts[#stmts + 1] = string.format("local %s=%s.n-%d if %s<0 then %s=0 end %s=%d+%s-1 for %s=1,%s do %s[%d+%s-1]=%s[%d+%s] end", nv, vargs_v, np, nv, nv, top_v, ra, nv, lv, nv, R_v, ra, lv, vargs_v, np, lv)
                else
                    stmts[#stmts + 1] = string.format("for %s=1,%d do %s[%d+%s-1]=%s[%d+%s] end", lv, b - 1, R_v, ra, lv, vargs_v, np, lv)
                end
            -- Superinstructions (MacroFusion)
            elseif op == "LOADK_SETTABLE" then
                stmts[#stmts + 1] = string.format("%s[%d][%s]=%s", R_v, rr(a), rk_expr(kb, b, sid, acc_val), const_expr(bx, sid, acc_val))
            elseif op == "GETGLOBAL_CALL" then
                local cb, cc = inst.call_b or 0, inst.call_c or 0
                local ra = rr(a)
                local gk, fnv, av, nv, rv, lv = ng(), ng(), ng(), ng(), ng(), ng()
                local na_expr = (cb == 0) and string.format("(%s-%d)", top_v, ra) or tostring(cb - 1)
                local post = (cc == 0)
                    and string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, ra, rv, lv, rv, R_v, ra, lv, rv, lv)
                    or string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, cc - 1, R_v, ra, lv, rv, lv)
                stmts[#stmts + 1] = string.format("do local %s=%s local %s=%s %s[%d]=%s local %s={} local %s=%s for %s=1,%s do %s[%s]=%s[%d+%s] end local %s=%s(%s(%s(%s,1,%s))) %s end", gk, const_expr(bx, sid, acc_val), fnv, g_lookup(gk), R_v, ra, fnv, av, nv, na_expr, lv, nv, av, lv, R_v, ra, lv, rv, al_pk, fnv, al_un, av, nv, post)
            elseif op == "SELF_CALL" then
                local cb, cc = inst.call_b or 0, inst.call_c or 0
                local ra = rr(a)
                local ov, fnv, av, nv, rv, lv = ng(), ng(), ng(), ng(), ng(), ng()
                local na_expr = (cb == 0) and string.format("(%s-%d)", top_v, ra) or tostring(cb - 1)
                local post = (cc == 0)
                    and string.format("%s=%d+%s.n-1 for %s=1,%s.n do %s[%d+%s-1]=%s[%s] end", top_v, ra, rv, lv, rv, R_v, ra, lv, rv, lv)
                    or string.format("for %s=1,%d do %s[%d+%s-1]=%s[%s] end", lv, cc - 1, R_v, ra, lv, rv, lv)
                stmts[#stmts + 1] = string.format("do local %s=%s[%d] %s[%d]=%s local %s=%s[%s] %s[%d]=%s local %s={%s} local %s=%s for %s=2,%s do %s[%s]=%s[%d+%s] end local %s=%s(%s(%s(%s,1,%s))) %s end", ov, R_v, rr(b), R_v, rr(a + 1), ov, fnv, ov, rk_expr(kc, c, sid, acc_val), R_v, ra, fnv, av, ov, nv, na_expr, lv, nv, av, lv, R_v, ra, lv, rv, al_pk, fnv, al_un, av, nv, post)
            elseif op == "COMPARE_JMP" then
                local sid_sub = SUB_OPS[inst.sub_op] or 1
                local sym = (sid_sub == 1 and "==") or (sid_sub == 2 and "<") or "<="
                stmts[#stmts + 1] = string.format(
                    "if (%s%s%s)==%s then %s else %s end",
                    rk_expr(kb, b, sid, acc_val), sym, rk_expr(kc, c, sid, acc_val),
                    (a ~= 0) and "true" or "false",
                    tr_to_pc(sid, acc_val, pc + 1 + sbx),
                    tr_to_pc(sid, acc_val, pc + 1)
                )
                terminated = true
                break
            elseif op == "MOVE_RETURN" then
                if is_chunked then
                    stmts[#stmts + 1] = string.format("%s[%d]=%s[%d] %s %s%s=true %s={n=1,%s[%d]} %s=%s return", R_v, rr(a), R_v, rr(b), close_stmt, memo_clear, ret_flag_v, ret_vals_v, R_v, rr(a), st_var, end_expr)
                else
                    stmts[#stmts + 1] = string.format("%s[%d]=%s[%d] %s %sreturn %s[%d]", R_v, rr(a), R_v, rr(b), close_stmt, memo_clear, R_v, rr(a))
                end
                terminated = true
                break
            elseif op == "LOADK_ADD" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d]+%s", R_v, rr(a), R_v, rr(b), const_expr(bx, sid, acc_val))
            elseif op == "ARITH_STORE" then
                local sym = ({ ADD = "+", SUB = "-", MUL = "*", DIV = "/", MOD = "%", POW = "^" })[inst.sub_op] or "+"
                stmts[#stmts + 1] = string.format("%s[%d]=(%s%s%s)", R_v, rr(a), rk_expr(kb, b, sid, acc_val), sym, rk_expr(kc, c, sid, acc_val))
            elseif op == "GETTABLE_ADD" then
                stmts[#stmts + 1] = string.format("%s[%d]=%s[%d][%s]+%s", R_v, rr(a), R_v, rr(b), rk_expr(kc, c, sid, acc_val), const_expr(bx, sid, acc_val))
            end

            pc = pc + 1
        end
        if not terminated then
            local ns = (bi < #blk_ranges) and blk_sids[bi + 1] or end_sid
            local na = (bi < #blk_ranges) and blk_accs[bi + 1] or end_acc
            stmts[#stmts + 1] = coupled_transition(sid, ns, acc_val, na, st_var, acc_v, prng, sbox_info)
        end
        local real_body = table.concat(stmts, " ")
        local cond = make_state_predicate(sid, acc_val, st_var, acc_v, prng, sbox_info)
        local fake_bi = prng:range(1, #blk_ranges)
        local di_pick = prng:range(1, decoy_n)
        local use_full_decoy = (#blk_ranges <= 8) or (prng:range(1, 5) == 1)
        local decoy_branch = make_decoy_body(R_v, st_var, acc_v, bad_v, end_sid, sid, acc_val, blk_sids[fake_bi], blk_accs[fake_bi], decoy_sids[di_pick], decoy_accs[di_pick], r_off, max_stack, encode_str_call, prng, ng, sbox_info, memo_v, next_str_id, al_mf, use_full_decoy)
        if prng:range(1, 2) == 1 then
            real_body = string.format("if %s then %s else %s end", cond, real_body, decoy_branch)
        else
            real_body = string.format("if not %s then %s else %s end", cond, decoy_branch, real_body)
        end
        states[#states + 1] = { sid = sid, body = real_body, weight = (rng.end_pc - rng.start_pc + 1) }
    end

    -- Inject structurally indistinguishable honeypot decoy states
    for di = 1, decoy_n do
        local dsid = decoy_sids[di]
        local dacc = decoy_accs[di]
        local use_end = (prng:range(1, 3) == 1)
        local fbi = prng:range(1, #blk_ranges)
        local dnext = use_end and end_sid or blk_sids[fbi]
        local dnext_acc = use_end and end_acc or blk_accs[fbi]
        local alt_di = (di % decoy_n) + 1
        local alt_dsid = (alt_di ~= di) and decoy_sids[alt_di] or nil
        local alt_dacc = (alt_di ~= di) and decoy_accs[alt_di] or nil
        states[#states + 1] = { sid = dsid, body = make_decoy_body(R_v, st_var, acc_v, bad_v, end_sid, dsid, dacc, dnext, dnext_acc, alt_dsid, alt_dacc, r_off, max_stack, encode_str_call, prng, ng, sbox_info, memo_v, next_str_id, al_mf, true), weight = 1 }
    end

    local loop_prelude = ""
    local bst_code
    if is_chunked then
        table.sort(states, function(a, b) return a.sid < b.sid end)
        local CHUNK_MAX_STATES = 12
        local CHUNK_MAX_WEIGHT = 90
        local dsp_v = ng()
        local chunks = {}
        local lo = 1
        while lo <= #states do
            local hi = lo
            local w = states[lo].weight or 1
            while hi < #states and (hi - lo + 1) < CHUNK_MAX_STATES do
                local nw = w + (states[hi + 1].weight or 1)
                if nw > CHUNK_MAX_WEIGHT then break end
                hi = hi + 1
                w = nw
            end
            chunks[#chunks + 1] = {
                lo = lo, hi = hi,
                hi_sid = states[hi].sid,
                body = build_hybrid_dispatch(states, st_var, ng, opts.HybridDispatch == true, lo, hi, true, end_expr),
            }
            lo = hi + 1
        end
        local cdefs = { "local " .. dsp_v .. "={}" }
        for ci = 1, #chunks do
            cdefs[#cdefs + 1] = string.format("%s[%d]=function() %s end", dsp_v, ci, chunks[ci].body)
        end
        loop_prelude = table.concat(cdefs, " ") .. " "
        local function rec_chunk(clo, chi)
            if clo == chi then
                return string.format("%s[%d]()", dsp_v, clo)
            end
            local cmid = math.floor((clo + chi) / 2)
            local csplit = math.floor((chunks[cmid].hi_sid + states[chunks[cmid + 1].lo].sid) / 2) + 1
            return string.format("if %s<%d then %s else %s end", st_var, csplit, rec_chunk(clo, cmid), rec_chunk(cmid + 1, chi))
        end
        bst_code = rec_chunk(1, #chunks)
    else
        bst_code = build_hybrid_dispatch(states, st_var, ng, opts.HybridDispatch == true, nil, nil, false, end_expr)
    end

    local init_sid = blk_sids[1] or end_sid
    local init_acc = blk_accs[1] or end_acc

    -- Coupled poisoning + HYDRO_ENCFUNC key-hash gating (folded net offset: zero plaintext sid or hash)
    local pv = helpers.poison_var
    local eff_kh = (proto.enc_key_cfg and proto.enc_key_cfg.hash) or proto.enc_key_hash
    local init_st_expr, init_ac_expr
    if eff_kh then
        local net_sid = init_sid - eff_kh
        local net_acc = (init_acc - eff_kh) % 65536
        local sid_tail = (net_sid >= 0) and string.format("+%.0f", net_sid) or string.format("%.0f", net_sid)
        init_st_expr = string.format("%s%s%s", kh_v, sid_tail, pv and ("+" .. pv) or "")
        init_ac_expr = string.format("(%s+%.0f%s)%%65536", kh_v, net_acc, pv and ("+" .. pv .. "*17") or "")
    else
        init_st_expr = string.format("%d%s", init_sid, pv and ("+" .. pv) or "")
        init_ac_expr = pv and string.format("(%d+%s*17)%%65536", init_acc, pv) or tostring(init_acc)
    end

    local iter_v = nil
    if opts.MidChecks and helpers.capscheck_var and (is_root or (opts.FastChildChecks and proto_has_loop(insns))) then
        iter_v = ng()
    end
    local ck_arg = is_root and 1 or 2
    local mid_interval = prng:range(48, 127)
    local mid_init = iter_v and ("local " .. iter_v .. "=0 ") or ""
    local mid_chk = ""
    if iter_v then
        if pv then
            mid_chk = string.format("%s=%s+1 if %s%%%d==0 then %s(%d) %s=%s+%s end ", iter_v, iter_v, iter_v, mid_interval, helpers.capscheck_var, ck_arg, st_var, st_var, pv)
        else
            mid_chk = string.format("%s=%s+1 if %s%%%d==0 then %s(%d) end ", iter_v, iter_v, iter_v, mid_interval, helpers.capscheck_var, ck_arg)
        end
    end
    local ret_init = is_chunked and string.format("local %s,%s=false,nil ", ret_flag_v, ret_vals_v) or ""
    local ret_tail = is_chunked and string.format(" if %s then return %s(%s,1,%s.n) end", ret_flag_v, al_un, ret_vals_v, ret_vals_v) or ""
    local uv_init = needs_uv_mgmt and string.format("local %s,%s={},{} ", ouvs_v, olist_v) or ""

    local pi_v = ng()
    local fn_body = string.format(
        "function(%s,%s,%s,...)local %s,%s={},{}local %s=%s or (%s and %s()) or _ENV or _G local %s=%s(...)local %s=%d for %s=1,%d do %s[%s+%d]=%s[%s]end %slocal %s,%s,%s=%s,%s,0 %s%s%swhile %s~=%s do %s%s end %s%s end",
        iuvs_v, fenv_v, kh_v,
        R_v, memo_v,
        gv_v, fenv_v, al_gf, al_gf,
        vargs_v, al_pk,
        top_v, (proto.max_stack or 2) + r_off,
        pi_v, proto.num_params or 0, R_v, pi_v, r_off - 1, vargs_v, pi_v,
        uv_init,
        st_var, acc_v, bad_v, init_st_expr, init_ac_expr,
        ret_init, mid_init, loop_prelude,
        st_var, end_expr,
        mid_chk, bst_code,
        close_stmt, ret_tail
    )
    return fn_body
end

function StateMachine.emit(bundle, options)
    options = options or {}
    local prng = Seed.new(bundle.seed or 50505, "statemachine")
    local ng = make_name_gen(prng)
    local is_compact = (options.Compact == true)
    local use_rt = (options.RuntimeChecks == true) or (options.RobloxAntiTamper == true) or (options.SilentPoisoning == true)

    local protos_by_id = {}
    local proto_fn_names = {}
    local ptab_v = ng()
    local used_pk = {}
    for _, p in ipairs(bundle.protos) do
        protos_by_id[p.id] = p
        local pk
        repeat pk = prng:range(11, 99999) until not used_pk[pk]
        used_pk[pk] = true
        proto_fn_names[p.id] = string.format("%s[%d]", ptab_v, pk)
    end

    local cell_slots = { 1, 2, 3, 4, 5 }
    prng:shuffle(cell_slots)

    local poison_v = use_rt and ng() or nil
    local ck_v = use_rt and ng() or nil
    local ok_v = ng()

    local pk_v, un_v, mf_v, tc_v, rg_v, sg_v, gf_v, sh_v, sb_fn, ts_fn, sel_v = ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng(), ng()
    local di_v, env_v, dk_v, dv_v = ng(), ng(), ng(), ng()
    local guv_v, suv_v, cuv_v, ouv_v = ng(), ng(), ng(), ng()
    local aliases = {
        MF = mf_v, TC = tc_v, SB = sb_fn, UN = un_v,
        PK = pk_v, RG = rg_v, SG = sg_v, GF = gf_v, TS = ts_fn,
    }

    -- 3-round keyed non-linear CBC-packed S-Box (HydroVm v5.9)
    local sb_v = ng()
    local sb1, sb2, sb3 = {}, {}, {}
    for i = 0, 255 do sb1[i + 1] = i; sb2[i + 1] = i; sb3[i + 1] = i end
    prng:shuffle(sb1)
    prng:shuffle(sb2)
    prng:shuffle(sb3)
    local sb_tbl = {}
    local sb_k0, sb_k1 = prng:range(11, 241), prng:range(3, 59) * 2 + 1
    local sb_k2, sb_k3 = prng:range(17, 229), prng:range(5, 43) * 2 + 1
    local sb_m1 = prng:range(3, 127) * 2 + 1
    local sb_im1 = mod_inv_256(sb_m1)
    local sb1_raw, sb2_raw, sb3_raw = {}, {}, {}
    local sp1, sp2, sp3 = sb_k0 % 256, sb_k2 % 256, (sb_k0 + sb_k2) % 256
    for i = 0, 255 do
        local v1, v2, v3 = sb1[i + 1], sb2[i + 1], sb3[i + 1]
        local c1 = (v1 * sb_m1 + sp1 + i * sb_k1) % 256
        local c2 = (v2 + sp2 + i * sb_k3) % 256
        local c3 = (v3 + sp3 + i * 11) % 256
        sb1_raw[i + 1] = string.char(c1)
        sb2_raw[i + 1] = string.char(c2)
        sb3_raw[i + 1] = string.char(c3)
        sp1 = (sp1 * 2 + c1 + v1 * 2) % 256
        sp2 = (sp2 * 2 + c2 + v2 * 2) % 256
        sp3 = (sp3 * 2 + c3 + v3 * 2) % 256
        sb_tbl[i] = sb3[sb2[v1 + 1] + 1]
    end
    local sb_p1, sb_p2, sb_p3, sb_t1, sb_t2, sb_t3, sb_i = ng(), ng(), ng(), ng(), ng(), ng(), ng()
    local sb_c1, sb_c2, sb_c3 = ng(), ng(), ng()
    local sb_pv_expr = poison_v and ("+" .. poison_v) or ""
    local sb_decl = string.format(
        "local %s,%s,%s,%s,%s,%s,%s={},{},{},{},%s,%s,%s " ..
        "do local %s,%s,%s=%d,%d,%d for %s=0,255 do " ..
        "local %s=%s(%s,%s+1) local %s=((%s-%s-%s*%d)*%d)%%256 %s[%s]=%s %s=(%s*2+%s+%s*2)%%256 " ..
        "local %s=%s(%s,%s+1) local %s=(%s-%s-%s*%d)%%256 %s[%s]=%s %s=(%s*2+%s+%s*2)%%256 " ..
        "local %s=%s(%s,%s+1) local %s=(%s-%s-%s*11)%%256 %s[%s]=%s %s=(%s*2+%s+%s*2)%%256 " ..
        "end end for %s=0,255 do %s[%s]=%s[%s[(%s[%s]%s)%%256]]end",
        sb_v, sb_t1, sb_t2, sb_t3, sb_p1, sb_p2, sb_p3,
        pack_bytes(table.concat(sb1_raw)), pack_bytes(table.concat(sb2_raw)), pack_bytes(table.concat(sb3_raw)),
        sb_c1, sb_c2, sb_c3, sb_k0 % 256, sb_k2 % 256, (sb_k0 + sb_k2) % 256, sb_i,
        di_v, sb_fn, sb_p1, sb_i, dv_v, di_v, sb_c1, sb_i, sb_k1, sb_im1, sb_t1, sb_i, dv_v, sb_c1, sb_c1, di_v, dv_v,
        di_v, sb_fn, sb_p2, sb_i, dv_v, di_v, sb_c2, sb_i, sb_k3, sb_t2, sb_i, dv_v, sb_c2, sb_c2, di_v, dv_v,
        di_v, sb_fn, sb_p3, sb_i, dv_v, di_v, sb_c3, sb_i, sb_t3, sb_i, dv_v, sb_c3, sb_c3, di_v, dv_v,
        sb_i, sb_v, sb_i, sb_t3, sb_t2, sb_t1, sb_i, sb_pv_expr
    )

    local sbox_info = { var = sb_v, tbl = sb_tbl }
    local vtab_v = ng()
    local mf_decl, encode_str_call = build_str_factory(prng, ng, vtab_v, sbox_info, aliases, options.EphemeralStrings == true)

    local helpers = {
        protos_by_id = protos_by_id,
        cell_slots = cell_slots,
        sbox_info = sbox_info,
        poison_var = poison_v,
        capscheck_var = ck_v,
        aliases = aliases,
        guv = guv_v,
        suv = suv_v,
        cuv = cuv_v,
        ouv = ouv_v,
    }

    local fn_defs = {}
    for _, p in ipairs(bundle.protos) do
        local is_root = (p.id == bundle.root.id)
        fn_defs[#fn_defs + 1] = proto_fn_names[p.id] .. "=" .. emit_proto_fn(p, proto_fn_names, encode_str_call, helpers, prng, ng, options, is_root)
    end
    prng:shuffle(fn_defs)

    local k_key = prng:range(17, 239)
    local k_step = prng:range(1, 14) * 2 + 1
    local k_mul = prng:range(3, 127) * 2 + 1
    local k_imul = mod_inv_256(k_mul)
    local function enc_builtin(name)
        local buf = {}
        local prev = (k_key + #name * 13) % 256
        for i = 1, #name do
            local p = name:byte(i)
            local c = (p * k_mul + prev + i * k_step + k_key) % 256
            buf[i] = tostring(c)
            prev = (prev * 2 + c + p * 2) % 256
        end
        return string.format("%s({%s})", dk_v, table.concat(buf, ","))
    end
    local sg_init_stmt
    if options.HardcodeGlobals ~= false then
        local g_names = { "math", "string", "table", "type", "tostring", "tonumber", "pairs", "ipairs", "next", "pcall", "xpcall", "select", "rawget", "rawset", "rawequal", "error", "assert" }
        prng:shuffle(g_names)
        local enc_list = {}
        for i, gn in ipairs(g_names) do
            enc_list[i] = enc_builtin(gn)
        end
        local gl_v, gi_v, gk_v = ng(), ng(), ng()
        sg_init_stmt = string.format(
            "local %s={} do local %s={%s} for %s=1,%d do local %s=%s[%s] %s[%s]=%s[%s] end %s[%s]=%s end",
            sg_v, gl_v, table.concat(enc_list, ","), gi_v, #enc_list, gk_v, gl_v, gi_v, sg_v, gk_v, env_v, gk_v, sg_v, enc_builtin("unpack"), un_v
        )
    else
        sg_init_stmt = string.format("local %s={}", sg_v)
    end

    local c_val, c_link, c_open, c_stk, c_reg = cell_slots[1], cell_slots[2], cell_slots[3], cell_slots[4], cell_slots[5]
    local uv_decl
    do
        local u1, u2, u3, u4, u5, u6 = ng(), ng(), ng(), ng(), ng(), ng()
        uv_decl = string.format(
            "local function %s(%s)if %s[%d]then return %s[%d][%s[%d]]end return %s[%d][%d]end " ..
            "local function %s(%s,%s)if %s[%d]then %s[%d][%s[%d]]=%s else %s[%d][%d]=%s end end " ..
            "local function %s(%s,%s,%s)for %s=#%s,1,-1 do local %s=%s[%s]if %s>=%s then local %s=%s[%s]if %s then %s[%d]=%s[%d][%s]%s[%d]=false %s[%s]=nil end %s[%s]=%s[#%s]%s[#%s]=nil end end end " ..
            "local function %s(%s,%s,%s,%s)local %s=%s[%s]if not %s then %s={[%d]=nil,[%d]=true,[%d]=%s,[%d]=%s}%s[%d]=%s %s[%s]=%s %s[#%s+1]=%s end return %s end",
            guv_v, u1, u1, c_open, u1, c_stk, u1, c_reg, u1, c_link, c_val,
            suv_v, u1, u2, u1, c_open, u1, c_stk, u1, c_reg, u2, u1, c_link, c_val, u2,
            cuv_v, u1, u2, u3, u4, u1, u5, u1, u4, u5, u3, u6, u2, u5, u6, u6, c_val, u6, c_stk, u5, u6, c_open, u2, u5, u1, u4, u1, u1, u1, u1,
            ouv_v, u1, u2, u3, u4, u5, u2, u4, u5, u5, c_val, c_open, c_stk, u3, c_reg, u4, u5, c_link, u5, u2, u4, u5, u1, u1, u4, u5
        )
    end

    local cf_v = ng()
    local root_kh = (bundle.root.enc_key_hash or (bundle.root.enc_key_cfg and bundle.root.enc_key_cfg.hash)) and 0 or prng:range(101, 999999)
    local prim_decl = use_rt
        and string.format("%s=%s or function(t,k)return t[k]end local %s=%s[%s]", rg_v, rg_v, gf_v, env_v, enc_builtin("getfenv"))
        or string.format("local %s,%s,%s,%s,%s,%s,%s=%s[%s][%s],%s[%s] or (%s[%s] and %s[%s][%s]),%s[%s] or function(t,k)return t[k]end,%s[%s],%s[%s],%s[%s][%s],%s[%s]",
            mf_v, un_v, rg_v, gf_v, ts_fn, sb_fn, sel_v,
            env_v, enc_builtin("math"), enc_builtin("floor"),
            env_v, enc_builtin("unpack"), env_v, enc_builtin("table"), env_v, enc_builtin("table"), enc_builtin("unpack"),
            env_v, enc_builtin("rawget"),
            env_v, enc_builtin("getfenv"),
            env_v, enc_builtin("tostring"),
            env_v, enc_builtin("string"), enc_builtin("byte"),
            env_v, enc_builtin("select"))
    local rev_parts = {
        use_rt
            and string.format("local %s={} for %s=0,255 do %s[%s]=%s(%s) end", vtab_v, di_v, vtab_v, di_v, cf_v, di_v)
            or string.format("local %s={} for %s=0,255 do %s[%s]=string.char(%s) end", vtab_v, di_v, vtab_v, di_v, di_v),
        use_rt and "" or string.format("local %s=table.concat", tc_v),
        string.format("local function %s(%s)local %s,%s={},(%d+#%s*13)%%256 for %s=1,#%s do local %s=%s[%s]local %s=((%s-%s-%s*%d-%d)*%d)%%256 %s[%s]=%s[%s]%s=(%s*2+%s+%s*2)%%256 end return %s(%s)end",
            dk_v, dv_v, di_v, sb_c1, k_key, dv_v,
            sh_v, dv_v, sb_c2, dv_v, sh_v,
            sb_c3, sb_c2, sb_c1, sh_v, k_step, k_key, k_imul,
            di_v, sh_v, vtab_v, sb_c3,
            sb_c1, sb_c1, sb_c2, sb_c3,
            tc_v, di_v),
        string.format("local %s=(getfenv and getfenv()) or _ENV or _G", env_v),
        prim_decl,
        string.format("local %s=%s[35] local function %s(...)return{n=%s(%s,...),...}end", sh_v, vtab_v, pk_v, sel_v, sh_v),
        sg_init_stmt,
        sb_decl,
        mf_decl,
        uv_decl,
        "local " .. ptab_v .. "={}",
        table.concat(fn_defs, " "),
        string.format("return %s({},%s and %s(1),%d,...)", proto_fn_names[bundle.root.id], gf_v, gf_v, root_kh),
    }
    local assembled = table.concat(rev_parts, " ")

    local outer
    if use_rt then
        local rt_opts = {}
        for k, v in pairs(options) do rt_opts[k] = v end
        rt_opts.NeutralErrors = true
        -- Coupled key-material poisoning: poison_v feeds directly into S-Box, init_sid, and acc_init.
        -- Reuse sealed primitives exported directly from Runtime.wrap (zero duplicate stdlib fetches/tells).
        local boot_wrapped = Runtime.wrap(
            "local " .. ok_v .. "=1",
            { ok_v },
            rt_opts,
            ng,
            ck_v,
            poison_v,
            { CF = cf_v, CAT = tc_v, BF = sb_fn, FLR = mf_v, UNP = un_v, SEL = sel_v, TS = ts_fn, RG = rg_v }
        )
        outer = "return(function(...) " .. boot_wrapped .. " " .. assembled .. " end)(...);"
    else
        outer = "return(function(...) " .. assembled .. " end)(...);"
    end
    if outer:find("[\r\n]") then
        outer = outer:gsub("[\r\n]+", " ")
    end

    local header = build_safe_header(options.Header, is_compact)
    if is_compact then
        local res = header .. " " .. outer
        if res:find("[\r\n]") then res = res:gsub("[\r\n]+", "") end
        return res
    else
        return header .. "\n\n" .. outer
    end
end

return StateMachine
