module dexscope::disasm;
import std::io;
import dexscope::sys;
import dexscope::ui;
import dexscope::rules;
import dexscope::dex;

// ---------------------------------------------------------------------------
//  Dalvik bytecode disassembler: decodes every instruction format, resolves
//  string / type / field / method references, and flags sensitive API calls.
// ---------------------------------------------------------------------------

const String[*] OP_LOW = { "nop", "move", "move/from16", "move/16", "move-wide", "move-wide/from16", "move-wide/16", "move-object", "move-object/from16", "move-object/16", "move-result", "move-result-wide", "move-result-object", "move-exception", "return-void", "return", "return-wide", "return-object", "const/4", "const/16", "const", "const/high16", "const-wide/16", "const-wide/32", "const-wide", "const-wide/high16", "const-string", "const-string/jumbo", "const-class", "monitor-enter", "monitor-exit", "check-cast", "instance-of", "array-length", "new-instance", "new-array", "filled-new-array", "filled-new-array/range", "fill-array-data", "throw", "goto", "goto/16", "goto/32", "packed-switch", "sparse-switch", "cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long", "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le", "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez", "unused", "unused", "unused", "unused", "unused", "unused", "aget", "aget-wide", "aget-object", "aget-boolean", "aget-byte", "aget-char", "aget-short", "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte", "aput-char", "aput-short", "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short", "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short", "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short", "sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short", "invoke-virtual", "invoke-super", "invoke-direct", "invoke-static", "invoke-interface", "unused", "invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range", "invoke-interface/range", "unused", "unused", "neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double", "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double", "float-to-int", "float-to-long", "float-to-double", "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short" };
const String[*] BIN_NAMES = { "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int", "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long", "add-float", "sub-float", "mul-float", "div-float", "rem-float", "add-double", "sub-double", "mul-double", "div-double", "rem-double" };
const String[*] LIT16 = { "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16" };
const String[*] LIT8 = { "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8" };

const uint F_10X = 0;
const uint F_12X = 1;
const uint F_11N = 2;
const uint F_11X = 3;
const uint F_10T = 4;
const uint F_20T = 5;
const uint F_22X = 6;
const uint F_21T = 7;
const uint F_21S = 8;
const uint F_21H = 9;
const uint F_21C = 10;
const uint F_23X = 11;
const uint F_22B = 12;
const uint F_22T = 13;
const uint F_22S = 14;
const uint F_22C = 15;
const uint F_30T = 16;
const uint F_32X = 17;
const uint F_31I = 18;
const uint F_31T = 19;
const uint F_31C = 20;
const uint F_35C = 21;
const uint F_3RC = 22;
const uint F_51L = 23;
const uint F_45CC = 24;
const uint F_4RCC = 25;

const uint R_NONE = 0;
const uint R_STR = 1;
const uint R_TYPE = 2;
const uint R_FIELD = 3;
const uint R_METH = 4;

fn String op_name(uint op)
{
    if (op < 0x90) return OP_LOW[op];
    if (op < 0xb0) return BIN_NAMES[op - 0x90];
    if (op < 0xd0) return sys::cat(BIN_NAMES[op - 0xb0], "/2addr");
    if (op < 0xd8) return LIT16[op - 0xd0];
    if (op < 0xe3) return LIT8[op - 0xd8];
    if (op == 0xfa) return "invoke-polymorphic";
    if (op == 0xfb) return "invoke-polymorphic/range";
    if (op == 0xfc) return "invoke-custom";
    if (op == 0xfd) return "invoke-custom/range";
    if (op == 0xfe) return "const-method-handle";
    if (op == 0xff) return "const-method-type";
    return "unused";
}

fn uint op_fmt(uint op)
{
    if (op == 0x00 || op == 0x0e) return F_10X;
    if (op == 0x01 || op == 0x04 || op == 0x07) return F_12X;
    if (op == 0x02 || op == 0x05 || op == 0x08) return F_22X;
    if (op == 0x03 || op == 0x06 || op == 0x09) return F_32X;
    if (op <= 0x11) return F_11X;
    if (op == 0x12) return F_11N;
    if (op == 0x13 || op == 0x16) return F_21S;
    if (op == 0x14 || op == 0x17) return F_31I;
    if (op == 0x15 || op == 0x19) return F_21H;
    if (op == 0x18) return F_51L;
    if (op == 0x1a) return F_21C;
    if (op == 0x1b) return F_31C;
    if (op == 0x1c) return F_21C;
    if (op == 0x1d || op == 0x1e) return F_11X;
    if (op == 0x1f) return F_21C;
    if (op == 0x20) return F_22C;
    if (op == 0x21) return F_12X;
    if (op == 0x22) return F_21C;
    if (op == 0x23) return F_22C;
    if (op == 0x24) return F_35C;
    if (op == 0x25) return F_3RC;
    if (op == 0x26) return F_31T;
    if (op == 0x27) return F_11X;
    if (op == 0x28) return F_10T;
    if (op == 0x29) return F_20T;
    if (op == 0x2a) return F_30T;
    if (op <= 0x2c) return F_31T;
    if (op <= 0x31) return F_23X;
    if (op <= 0x37) return F_22T;
    if (op <= 0x3d) return F_21T;
    if (op <= 0x43) return F_10X;
    if (op <= 0x51) return F_23X;
    if (op <= 0x5f) return F_22C;
    if (op <= 0x6d) return F_21C;
    if (op <= 0x72) return F_35C;
    if (op == 0x73) return F_10X;
    if (op <= 0x78) return F_3RC;
    if (op <= 0x7a) return F_10X;
    if (op <= 0x8f) return F_12X;
    if (op <= 0xaf) return F_23X;
    if (op <= 0xcf) return F_12X;
    if (op <= 0xd7) return F_22S;
    if (op <= 0xe2) return F_22B;
    if (op <= 0xf9) return F_10X;
    if (op == 0xfa) return F_45CC;
    if (op == 0xfb) return F_4RCC;
    if (op == 0xfc) return F_35C;
    if (op == 0xfd) return F_3RC;
    return F_21C;
}

fn uint op_ref(uint op)
{
    if (op == 0x1a || op == 0x1b) return R_STR;
    if (op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22 || op == 0x23 || op == 0x24 || op == 0x25) return R_TYPE;
    if (op >= 0x52 && op <= 0x6d) return R_FIELD;
    if (op >= 0x6e && op <= 0x78 && op != 0x73) return R_METH;
    if (op == 0xfa || op == 0xfb) return R_METH;
    return R_NONE;
}

fn bool is_invoke(uint op)
{
    return (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78);
}

fn int s8(uint v)
{
    uint x = v & 0xFF;
    if (x >= 128) return (int)x - 256;
    return (int)x;
}

fn int s16(uint v)
{
    uint x = v & 0xFFFF;
    if (x >= 32768) return (int)x - 65536;
    return (int)x;
}

fn String vr(uint n)
{
    return sys::cat("v", sys::utoa((ulong)n, false));
}

fn String slit(int v)
{
    if (v < 0) return sys::cat("#-", sys::utoa((ulong)(-(long)v), false));
    return sys::cat("#", sys::utoa((ulong)v, false));
}

fn String target(uint cur, int off)
{
    int t = (int)cur + off;
    return sys::cat("-> 0x", sys::htoa((ulong)(uint)t, 4));
}

fn String ref_str(dex::Dex* dx, uint kind, uint idx)
{
    if (kind == R_STR) return sys::cat("\"", sys::clean(dx.str(idx), 60), "\"");
    if (kind == R_TYPE) return dx.type_name(idx);
    if (kind == R_FIELD) return dx.field_ref(idx);
    if (kind == R_METH) return dx.method_ref(idx);
    return "";
}

fn String reglist(uint cnt, uint u2, uint g)
{
    uint[5] regs;
    regs[0] = u2 & 0xF;
    regs[1] = (u2 >> 4) & 0xF;
    regs[2] = (u2 >> 8) & 0xF;
    regs[3] = (u2 >> 12) & 0xF;
    regs[4] = g;
    String list = "";
    for (uint i = 0; i < cnt && i < 5; i++)
    {
        if (i > 0) list = sys::cat(list, ", ");
        list = sys::cat(list, vr(regs[i]));
    }
    return sys::cat("{", list, "}");
}

fn String operands(dex::Dex* dx, char[] d, usz ip, uint op, uint cur)
{
    uint fmt = op_fmt(op);
    uint u0 = sys::rd16(d, ip);
    uint u1 = sys::rd16(d, ip + 2);
    uint u2 = sys::rd16(d, ip + 4);
    uint a = (u0 >> 8) & 0xF;
    uint b = (u0 >> 12) & 0xF;
    uint aa = u0 >> 8;
    uint rk = op_ref(op);

    if (fmt == F_10X) return "";
    if (fmt == F_12X) return sys::cat(vr(a), ", ", vr(b));
    if (fmt == F_11N)
    {
        int lit = (int)b;
        if (lit >= 8) lit -= 16;
        return sys::cat(vr(a), ", ", slit(lit));
    }
    if (fmt == F_11X) return vr(aa);
    if (fmt == F_10T) return target(cur, s8(aa));
    if (fmt == F_20T) return target(cur, s16(u1));
    if (fmt == F_22X) return sys::cat(vr(aa), ", ", vr(u1));
    if (fmt == F_21T) return sys::cat(vr(aa), ", ", target(cur, s16(u1)));
    if (fmt == F_21S) return sys::cat(vr(aa), ", ", slit(s16(u1)));
    if (fmt == F_21H) return sys::cat(vr(aa), ", #0x", sys::htoa((ulong)u1, 4), "0000");
    if (fmt == F_21C) return sys::cat(vr(aa), ", ", ref_str(dx, rk, u1));
    if (fmt == F_23X) return sys::cat(vr(aa), ", ", vr(u1 & 0xFF), ", ", vr(u1 >> 8));
    if (fmt == F_22B) return sys::cat(vr(aa), ", ", vr(u1 & 0xFF), ", ", slit(s8(u1 >> 8)));
    if (fmt == F_22T) return sys::cat(vr(a), ", ", vr(b), ", ", target(cur, s16(u1)));
    if (fmt == F_22S) return sys::cat(vr(a), ", ", vr(b), ", ", slit(s16(u1)));
    if (fmt == F_22C) return sys::cat(vr(a), ", ", vr(b), ", ", ref_str(dx, rk, u1));
    if (fmt == F_30T) return target(cur, (int)(u1 | (u2 << 16)));
    if (fmt == F_32X) return sys::cat(vr(u1), ", ", vr(u2));
    if (fmt == F_31I) return sys::cat(vr(aa), ", ", slit((int)(u1 | (u2 << 16))));
    if (fmt == F_31T) return sys::cat(vr(aa), ", ", target(cur, (int)(u1 | (u2 << 16))));
    if (fmt == F_31C) return sys::cat(vr(aa), ", ", ref_str(dx, rk, u1 | (u2 << 16)));
    if (fmt == F_35C || fmt == F_45CC)
    {
        return sys::cat(reglist(b, u2, a), ", ", ref_str(dx, rk, u1));
    }
    if (fmt == F_3RC || fmt == F_4RCC)
    {
        String regs = "";
        if (aa > 0) regs = sys::cat(vr(u2), " .. ", vr(u2 + aa - 1));
        return sys::cat("{", regs, "}, ", ref_str(dx, rk, u1));
    }
    if (fmt == F_51L)
    {
        ulong lv = (ulong)u1 | ((ulong)u2 << 16) | ((ulong)sys::rd16(d, ip + 6) << 32) | ((ulong)sys::rd16(d, ip + 8) << 48);
        return sys::cat(vr(aa), ", #0x", sys::htoa(lv, 16));
    }
    return "";
}

fn int mn_col(uint op)
{
    if (is_invoke(op)) return ui::C_ACCENT;
    if (op == 0x1a || op == 0x1b) return ui::C_GOOD;
    if (op >= 0x28 && op <= 0x3d) return ui::C_VIOLET;
    if ((op >= 0x0e && op <= 0x11) || op == 0x27) return ui::C_WARN;
    return ui::C_TEXT;
}

fn void print_line(uint cur, int color, String mn, String ops, String flag, int sev)
{
    ui::bar();
    ui::put(ui::C_DIM, sys::htoa((ulong)cur, 4));
    io::print("  ");
    ui::cell(color, mn, 24);
    ui::put(ui::C_TEXT, sys::clean(ops, 50));
    if (flag.len > 0)
    {
        io::print("  ");
        ui::put(ui::sev_col(sev), sys::cat("⚑ ", flag));
    }
    ui::nl();
}

fn void dump_method(dex::Dex* dx, char[] d, String dexname, String full, uint acc, usz code)
{
    uint regs = sys::rd16(d, code);
    uint ins = sys::rd16(d, code + 2);
    uint outs = sys::rd16(d, code + 4);
    uint units = sys::rd32(d, code + 12);
    ui::section(sys::clean(full, 72));
    ui::kv("Dex", dexname);
    ui::kv("Frame", sys::cat("registers ", sys::utoa((ulong)regs, false), "  ·  ins ", sys::utoa((ulong)ins, false), "  ·  outs ", sys::utoa((ulong)outs, false), "  ·  ", sys::utoa((ulong)units, true), " code units  ·  access 0x", sys::htoa((ulong)acc, 4)));
    ui::gap();

    usz ip = code + 16;
    usz end = ip + (usz)units * 2;
    if (end > d.len) end = d.len;
    uint cur = 0;
    uint shown = 0;
    while (ip + 2 <= end)
    {
        uint op = d[ip];
        uint hi = d[ip + 1];
        ulong ilen = dex::op_len(op);
        if (op == 0 && hi != 0)
        {
            String pn = "array-data-payload";
            if (hi == 1)
            {
                ilen = (ulong)sys::rd16(d, ip + 2) * 2 + 4;
                pn = "packed-switch-payload";
            }
            if (hi == 2)
            {
                ilen = (ulong)sys::rd16(d, ip + 2) * 4 + 2;
                pn = "sparse-switch-payload";
            }
            if (hi == 3)
            {
                ilen = (((ulong)sys::rd32(d, ip + 4) * sys::rd16(d, ip + 2)) + 1) / 2 + 4;
            }
            print_line(cur, ui::C_DIM, pn, "", "", 0);
        }
        else
        {
            String flag = "";
            int sev = 0;
            uint u1 = sys::rd16(d, ip + 2);
            if (is_invoke(op) && u1 < dx.nmeth)
            {
                int r = rules::api_find(dx.type_name(dx.method_class(u1)), dx.method_name(u1));
                if (r >= 0)
                {
                    flag = rules::API_RULES[r].cat;
                    sev = rules::API_RULES[r].sev;
                }
            }
            if (op == 0x1a)
            {
                String sv = dx.str(u1);
                if (sys::has(sv, "http://") || sys::has(sv, "https://"))
                {
                    flag = "URL";
                    sev = 1;
                }
            }
            print_line(cur, mn_col(op), op_name(op), operands(dx, d, ip, op, cur), flag, sev);
        }
        if (ilen == 0 || ilen > 0x7FFFFFF) break;
        ip += (usz)ilen * 2;
        cur += (uint)ilen;
        shown++;
        if (shown >= 4000)
        {
            ui::note("... output truncated at 4000 instructions");
            break;
        }
    }
    ui::endcap();
}

// Disassembles every method whose "Lcls;->name" contains `filter`. Returns #methods dumped.
fn uint disassemble(char[] d, String dexname, String filter, uint limit)
{
    dex::Dex dx;
    if (!dex::open_ctx(d, &dx)) return 0;
    uint nclass = sys::rd32(d, 96);
    uint class_off = sys::rd32(d, 100);
    if ((usz)class_off + (usz)nclass * 32 > d.len) return 0;
    uint found = 0;
    for (uint ci = 0; ci < nclass; ci++)
    {
        usz cd = (usz)class_off + (usz)ci * 32;
        String cname = dx.type_name(sys::rd32(d, cd));
        uint cdata = sys::rd32(d, cd + 24);
        if (cdata == 0 || cdata >= d.len) continue;
        usz p = cdata;
        uint sf = dex::uleb(d, &p);
        uint inf = dex::uleb(d, &p);
        uint dm = dex::uleb(d, &p);
        uint vm = dex::uleb(d, &p);
        if (sf > 65535 || inf > 65535 || dm > 65535 || vm > 65535) continue;
        for (uint i = 0; i < sf + inf; i++)
        {
            dex::uleb(d, &p);
            dex::uleb(d, &p);
        }
        for (uint g = 0; g < 2; g++)
        {
            uint cnt = vm;
            if (g == 0) cnt = dm;
            uint midx = 0;
            for (uint k = 0; k < cnt; k++)
            {
                if (p >= d.len) break;
                midx += dex::uleb(d, &p);
                uint acc = dex::uleb(d, &p);
                uint code = dex::uleb(d, &p);
                if (code == 0 || (usz)code + 16 > d.len) continue;
                String full = sys::cat(cname, "->", dx.method_name(midx));
                if (!sys::has(full, filter)) continue;
                if (found >= limit)
                {
                    ui::nl();
                    ui::fail("Limit reached. Use -n <N> to disassemble more methods.");
                    return found;
                }
                found++;
                dump_method(&dx, d, dexname, full, acc, (usz)code);
            }
        }
    }
    return found;
}

// Prints classes whose name contains `filter`, with their method counts.
fn uint list_classes(char[] d, String filter, uint limit)
{
    dex::Dex dx;
    if (!dex::open_ctx(d, &dx)) return 0;
    uint nclass = sys::rd32(d, 96);
    uint class_off = sys::rd32(d, 100);
    if ((usz)class_off + (usz)nclass * 32 > d.len) return 0;
    uint shown = 0;
    for (uint ci = 0; ci < nclass; ci++)
    {
        usz cd = (usz)class_off + (usz)ci * 32;
        String cname = dx.type_name(sys::rd32(d, cd));
        if (!sys::has(cname, filter)) continue;
        uint cdata = sys::rd32(d, cd + 24);
        uint methods = 0;
        if (cdata != 0 && cdata < d.len)
        {
            usz p = cdata;
            dex::uleb(d, &p);
            dex::uleb(d, &p);
            uint dm = dex::uleb(d, &p);
            uint vm = dex::uleb(d, &p);
            methods = dm + vm;
        }
        if (shown >= limit)
        {
            ui::note("... list truncated");
            return shown;
        }
        ui::bar();
        ui::cell(ui::C_TEXT, cname, 70);
        ui::cellr(ui::C_DIM, sys::utoa((ulong)methods, false), 6);
        ui::put(ui::C_DIM, " methods");
        ui::nl();
        shown++;
    }
    return shown;
}
