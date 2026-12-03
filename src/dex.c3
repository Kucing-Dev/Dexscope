module dexscope::dex;
import dexscope::sys;
import dexscope::rules;
import dexscope::decode;

// ---------------------------------------------------------------------------
//  Inspektor DEX: header + checksum Adler32, tabel string/type/method, class_data,
//  dan walker bytecode Dalvik (panjang instruksi per opcode) untuk membangun
//  cross-reference "siapa memanggil API sensitif".
// ---------------------------------------------------------------------------

struct DexInfo
{
    String name;
    uint version;
    uint file_size;
    usz actual_size;
    bool adler_ok;
    bool size_ok;
    uint nstrings;
    uint ntypes;
    uint nmethods;
    uint nclasses;
    uint methods_defined;
    uint methods_with_code;
    uint native_methods;
    ulong insn_units;
    ulong invokes;
    uint short_names;
    uint api_refs;
}

struct Dex
{
    char[] d;
    uint str_off;
    uint nstr;
    uint type_off;
    uint ntype;
    uint meth_off;
    uint nmeth;
    uint field_off;
    uint nfield;
}

fn String Dex.str(&self, uint idx)
{
    String none;
    if (idx >= self.nstr) return none;
    uint off = sys::rd32(self.d, (usz)self.str_off + (usz)idx * 4);
    if (off == 0 || off >= self.d.len) return none;
    usz p = off;
    while (p < self.d.len && (self.d[p] & 0x80) != 0) p++;   // lewati ULEB128 panjang utf16
    p++;
    if (p >= self.d.len) return none;
    usz s = p;
    while (p < self.d.len && self.d[p] != 0) p++;
    return sys::view(self.d.ptr + s, p - s);
}

fn String Dex.type_name(&self, uint tidx)
{
    String none;
    if (tidx >= self.ntype) return none;
    uint sidx = sys::rd32(self.d, (usz)self.type_off + (usz)tidx * 4);
    return self.str(sidx);
}

fn uint Dex.method_class(&self, uint midx)
{
    return sys::rd16(self.d, (usz)self.meth_off + (usz)midx * 8);
}

fn String Dex.method_name(&self, uint midx)
{
    uint sidx = sys::rd32(self.d, (usz)self.meth_off + (usz)midx * 8 + 4);
    return self.str(sidx);
}

fn String Dex.field_ref(&self, uint idx)
{
    if (idx >= self.nfield) return "";
    usz base = (usz)self.field_off + (usz)idx * 8;
    String cls = self.type_name(sys::rd16(self.d, base));
    String ty = self.type_name(sys::rd16(self.d, base + 2));
    String nm = self.str(sys::rd32(self.d, base + 4));
    return sys::cat(cls, "->", nm, ":", ty);
}

fn String Dex.method_ref(&self, uint idx)
{
    if (idx >= self.nmeth) return "";
    return sys::cat(self.type_name(self.method_class(idx)), "->", self.method_name(idx));
}

fn bool open_ctx(char[] d, Dex* dx)
{
    if (d.len < 0x70) return false;
    if (d[0] != 'd' || d[1] != 'e' || d[2] != 'x' || d[3] != '\n') return false;
    dx.d = d;
    dx.nstr = sys::rd32(d, 56);
    dx.str_off = sys::rd32(d, 60);
    dx.ntype = sys::rd32(d, 64);
    dx.type_off = sys::rd32(d, 68);
    dx.nfield = sys::rd32(d, 80);
    dx.field_off = sys::rd32(d, 84);
    dx.nmeth = sys::rd32(d, 88);
    dx.meth_off = sys::rd32(d, 92);
    if ((usz)dx.str_off + (usz)dx.nstr * 4 > d.len) dx.nstr = 0;
    if ((usz)dx.type_off + (usz)dx.ntype * 4 > d.len) dx.ntype = 0;
    if ((usz)dx.field_off + (usz)dx.nfield * 8 > d.len) dx.nfield = 0;
    if ((usz)dx.meth_off + (usz)dx.nmeth * 8 > d.len) dx.nmeth = 0;
    return true;
}

fn uint uleb(char[] d, usz* p)
{
    uint result = 0;
    uint shift = 0;
    while (*p < d.len)
    {
        uint b = d[*p];
        (*p)++;
        if (shift < 32) result |= (b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        shift += 7;
    }
    return result;
}

fn uint adler32(char[] d)
{
    uint a = 1;
    uint b = 0;
    usz i = 0;
    while (i < d.len)
    {
        usz n = d.len - i;
        if (n > 5552) n = 5552;
        for (usz k = 0; k < n; k++)
        {
            a += d[i + k];
            b += a;
        }
        a %= 65521;
        b %= 65521;
        i += n;
    }
    return (b << 16) | a;
}

fn uint digit(char c)
{
    if (c >= '0' && c <= '9') return (uint)(c - '0');
    return 0;
}

// Panjang instruksi Dalvik dalam code unit (16-bit), per format opcode.
fn uint op_len(uint op)
{
    if (op <= 0x01) return 1;
    if (op == 0x02) return 2;
    if (op == 0x03) return 3;
    if (op == 0x04) return 1;
    if (op == 0x05) return 2;
    if (op == 0x06) return 3;
    if (op == 0x07) return 1;
    if (op == 0x08) return 2;
    if (op == 0x09) return 3;
    if (op <= 0x12) return 1;
    if (op == 0x13) return 2;
    if (op == 0x14) return 3;
    if (op == 0x15 || op == 0x16) return 2;
    if (op == 0x17) return 3;
    if (op == 0x18) return 5;
    if (op == 0x19 || op == 0x1a) return 2;
    if (op == 0x1b) return 3;
    if (op == 0x1c) return 2;
    if (op <= 0x1e) return 1;
    if (op <= 0x20) return 2;
    if (op == 0x21) return 1;
    if (op <= 0x23) return 2;
    if (op <= 0x26) return 3;
    if (op <= 0x28) return 1;
    if (op == 0x29) return 2;
    if (op <= 0x2c) return 3;
    if (op <= 0x3d) return 2;
    if (op <= 0x43) return 1;
    if (op <= 0x6d) return 2;
    if (op <= 0x72) return 3;
    if (op == 0x73) return 1;
    if (op <= 0x78) return 3;
    if (op <= 0x8f) return 1;
    if (op <= 0xaf) return 2;
    if (op <= 0xcf) return 1;
    if (op <= 0xe2) return 2;
    if (op <= 0xf9) return 1;
    if (op <= 0xfb) return 4;
    if (op <= 0xfd) return 3;
    return 2;
}

fn bool short_class(String desc)
{
    if (desc.len < 3) return false;
    usz end = desc.len;
    if (desc[end - 1] == ';') end--;
    usz start = 1;
    for (usz i = 1; i < end; i++) if (desc[i] == '/') start = i + 1;
    return end - start <= 2;
}

fn bool parse(char[] d, String name, DexInfo* info)
{
    if (d.len < 0x70) return false;
    if (d[0] != 'd' || d[1] != 'e' || d[2] != 'x' || d[3] != '\n') return false;
    info.name = name;
    info.version = digit(d[4]) * 100 + digit(d[5]) * 10 + digit(d[6]);
    info.file_size = sys::rd32(d, 32);
    info.actual_size = d.len;
    info.size_ok = info.file_size == d.len;
    info.adler_ok = adler32(d[12 : d.len - 12]) == sys::rd32(d, 8);

    Dex dx;
    dx.d = d;
    dx.nstr = sys::rd32(d, 56);
    dx.str_off = sys::rd32(d, 60);
    dx.ntype = sys::rd32(d, 64);
    dx.type_off = sys::rd32(d, 68);
    dx.nmeth = sys::rd32(d, 88);
    dx.meth_off = sys::rd32(d, 92);
    uint nclass = sys::rd32(d, 96);
    uint class_off = sys::rd32(d, 100);
    if ((usz)dx.str_off + (usz)dx.nstr * 4 > d.len) dx.nstr = 0;
    if ((usz)dx.type_off + (usz)dx.ntype * 4 > d.len) dx.ntype = 0;
    if ((usz)dx.meth_off + (usz)dx.nmeth * 8 > d.len) dx.nmeth = 0;
    if ((usz)class_off + (usz)nclass * 32 > d.len) nclass = 0;
    info.nstrings = dx.nstr;
    info.ntypes = dx.ntype;
    info.nmethods = dx.nmeth;
    info.nclasses = nclass;

    // 1) cocokkan setiap method_id dengan tabel API sensitif
    uint* mrule = (uint*)sys::alloc((usz)dx.nmeth * 4);
    for (uint i = 0; i < dx.nmeth; i++)
    {
        String cn = dx.type_name(dx.method_class(i));
        if (cn.len < 8) continue;
        int r = rules::api_find(cn, dx.method_name(i));
        if (r >= 0)
        {
            mrule[i] = (uint)r + 1;
            info.api_refs++;
        }
    }

    // 2) pindai string pool untuk IOC (URL, IP, perintah shell, anti-analisis...)
    for (uint i = 0; i < dx.nstr; i++)
    {
        String s = dx.str(i);
        rules::scan_string(s);
        decode::Decoded dd = decode::inspect(s);
        if (dd.ok)
        {
            rules::add_ioc(dd.kind, dd.text, dd.sev);
            if (sys::starts(dd.kind, "Decoded")) rules::scan_string(dd.text);
        }
    }

    // 3) telusuri class_defs -> class_data -> code_item -> instruksi
    for (uint ci = 0; ci < nclass; ci++)
    {
        usz cd = (usz)class_off + (usz)ci * 32;
        String cname = dx.type_name(sys::rd32(d, cd));
        if (short_class(cname)) info.short_names++;
        uint cdata = sys::rd32(d, cd + 24);
        if (cdata == 0 || cdata >= d.len) continue;

        usz p = cdata;
        uint sf = uleb(d, &p);
        uint inf = uleb(d, &p);
        uint dm = uleb(d, &p);
        uint vm = uleb(d, &p);
        if (sf > 65535 || inf > 65535 || dm > 65535 || vm > 65535) continue;
        for (uint i = 0; i < sf + inf; i++)
        {
            uleb(d, &p);
            uleb(d, &p);
        }
        for (uint g = 0; g < 2; g++)
        {
            uint cnt = g == 0 ? dm : vm;
            uint midx = 0;
            for (uint k = 0; k < cnt; k++)
            {
                if (p >= d.len) break;
                midx += uleb(d, &p);
                uint acc = uleb(d, &p);
                uint code = uleb(d, &p);
                info.methods_defined++;
                if ((acc & 0x100) != 0) info.native_methods++;
                if (code == 0 || (usz)code + 16 > d.len) continue;
                info.methods_with_code++;

                uint units = sys::rd32(d, (usz)code + 12);
                usz ip = (usz)code + 16;
                usz end = ip + (usz)units * 2;
                if (end > d.len) end = d.len;
                info.insn_units += units;
                while (ip + 2 <= end)
                {
                    uint op = d[ip];
                    uint hi = d[ip + 1];
                    ulong ilen = op_len(op);
                    if (op == 0 && hi != 0)
                    {
                        // pseudo-instruksi payload (switch / fill-array-data)
                        if (hi == 1) { ilen = (ulong)sys::rd16(d, ip + 2) * 2 + 4; }
                        else if (hi == 2) { ilen = (ulong)sys::rd16(d, ip + 2) * 4 + 2; }
                        else if (hi == 3) { ilen = ((ulong)sys::rd32(d, ip + 4) * sys::rd16(d, ip + 2) + 1) / 2 + 4; }
                    }
                    bool inv = (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78);
                    if (inv)
                    {
                        info.invokes++;
                        uint callee = sys::rd16(d, ip + 2);
                        if (callee < dx.nmeth && mrule[callee] != 0)
                        {
                            rules::record_hit((int)mrule[callee] - 1, cname, dx.method_name(midx));
                        }
                    }
                    if (ilen == 0 || ilen > 0x7FFFFFFF) break;
                    ip += (usz)ilen * 2;
                }
            }
        }
    }
    return true;
}
