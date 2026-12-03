module dexscope::inflate;
import dexscope::sys;

// ---------------------------------------------------------------------------
//  DEFLATE decoder (RFC 1951) murni — algoritma setara "puff" milik Mark Adler.
//  Dipakai untuk mengekstrak entri APK (ZIP) tanpa zlib / JVM.
// ---------------------------------------------------------------------------

const uint[29] LBASE = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
const uint[29] LEXT = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
const uint[30] DBASE = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
const uint[30] DEXT = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
const uint[19] ORDER = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

struct BitReader
{
    char[] src;
    usz pos;
    uint bitbuf;
    uint bitcnt;
    bool err;
}

struct Sink
{
    char* buf;
    usz cap;
    usz pos;
}

struct Huff
{
    uint[16] count;
    uint[288] symbol;
}

fn uint BitReader.bits(&self, uint need)
{
    uint val = self.bitbuf;
    while (self.bitcnt < need)
    {
        if (self.pos >= self.src.len)
        {
            self.err = true;
            return 0;
        }
        val |= (uint)self.src[self.pos] << self.bitcnt;
        self.pos++;
        self.bitcnt += 8;
    }
    self.bitbuf = val >> need;
    self.bitcnt -= need;
    return val & (((uint)1 << need) - 1);
}

fn int decode_sym(BitReader* br, Huff* h)
{
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= 15; len++)
    {
        code |= (int)br.bits(1);
        int count = (int)h.count[len];
        if (code - count < first) return (int)h.symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
        if (br.err) return -2;
    }
    return -9;
}

fn int build_huff(Huff* h, uint* length, uint n)
{
    for (uint i = 0; i <= 15; i++) h.count[i] = 0;
    for (uint i = 0; i < n; i++) h.count[length[i]]++;
    if (h.count[0] == n) return 0;
    int left = 1;
    for (uint len = 1; len <= 15; len++)
    {
        left <<= 1;
        left -= (int)h.count[len];
        if (left < 0) return left;
    }
    uint[16] offs;
    offs[1] = 0;
    for (uint len = 1; len < 15; len++) offs[len + 1] = offs[len] + h.count[len];
    for (uint i = 0; i < n; i++)
    {
        if (length[i] != 0)
        {
            h.symbol[offs[length[i]]] = i;
            offs[length[i]]++;
        }
    }
    return left;
}

fn int inflate_codes(BitReader* br, Sink* o, Huff* lc, Huff* dc)
{
    while (true)
    {
        int sym = decode_sym(br, lc);
        if (sym < 0) return sym;
        if (sym < 256)
        {
            if (o.pos >= o.cap) return -1;
            o.buf[o.pos] = (char)sym;
            o.pos++;
        }
        else if (sym == 256)
        {
            return 0;
        }
        else
        {
            sym -= 257;
            if (sym >= 29) return -10;
            uint len = LBASE[sym] + br.bits(LEXT[sym]);
            int ds = decode_sym(br, dc);
            if (ds < 0) return ds;
            if (ds >= 30) return -10;
            uint dist = DBASE[ds] + br.bits(DEXT[ds]);
            if (dist > o.pos) return -11;
            if (o.pos + len > o.cap) return -1;
            for (uint i = 0; i < len; i++)
            {
                o.buf[o.pos] = o.buf[o.pos - dist];
                o.pos++;
            }
        }
        if (br.err) return -2;
    }
}

fn int inflate_stored(BitReader* br, Sink* o)
{
    br.bitbuf = 0;
    br.bitcnt = 0;
    if (br.pos + 4 > br.src.len) return -1;
    uint len = sys::rd16(br.src, br.pos);
    uint nlen = sys::rd16(br.src, br.pos + 2);
    br.pos += 4;
    if (len != ((~nlen) & 0xFFFF)) return -2;
    if (br.pos + len > br.src.len) return -1;
    if (o.pos + len > o.cap) return -1;
    for (uint i = 0; i < len; i++)
    {
        o.buf[o.pos] = br.src[br.pos + i];
        o.pos++;
    }
    br.pos += len;
    return 0;
}

fn int inflate_fixed(BitReader* br, Sink* o)
{
    uint[288] lengths;
    for (uint s = 0; s < 144; s++) lengths[s] = 8;
    for (uint s = 144; s < 256; s++) lengths[s] = 9;
    for (uint s = 256; s < 280; s++) lengths[s] = 7;
    for (uint s = 280; s < 288; s++) lengths[s] = 8;
    Huff lencode;
    build_huff(&lencode, &lengths[0], 288);
    uint[30] dl;
    for (uint s = 0; s < 30; s++) dl[s] = 5;
    Huff distcode;
    build_huff(&distcode, &dl[0], 30);
    return inflate_codes(br, o, &lencode, &distcode);
}

fn int inflate_dynamic(BitReader* br, Sink* o)
{
    uint[320] lengths;
    Huff lencode;
    Huff distcode;
    uint nlen = br.bits(5) + 257;
    uint ndist = br.bits(5) + 1;
    uint ncode = br.bits(4) + 4;
    if (br.err) return -2;
    if (nlen > 286 || ndist > 30) return -3;
    for (uint i = 0; i < ncode; i++) lengths[ORDER[i]] = br.bits(3);
    for (uint i = ncode; i < 19; i++) lengths[ORDER[i]] = 0;
    int err = build_huff(&lencode, &lengths[0], 19);
    if (err != 0) return -4;

    uint idx = 0;
    while (idx < nlen + ndist)
    {
        int sym = decode_sym(br, &lencode);
        if (sym < 0) return sym;
        if (sym < 16)
        {
            lengths[idx] = (uint)sym;
            idx++;
        }
        else
        {
            uint prev = 0;
            uint rep = 0;
            if (sym == 16)
            {
                if (idx == 0) return -5;
                prev = lengths[idx - 1];
                rep = 3 + br.bits(2);
            }
            else if (sym == 17) { rep = 3 + br.bits(3); }
            else { rep = 11 + br.bits(7); }
            if (idx + rep > nlen + ndist) return -6;
            while (rep > 0)
            {
                lengths[idx] = prev;
                idx++;
                rep--;
            }
        }
        if (br.err) return -2;
    }
    if (lengths[256] == 0) return -7;
    err = build_huff(&lencode, &lengths[0], nlen);
    if (err < 0 || (err > 0 && nlen - lencode.count[0] != 1)) return -7;
    err = build_huff(&distcode, &lengths[nlen], ndist);
    if (err < 0 || (err > 0 && ndist - distcode.count[0] != 1)) return -8;
    return inflate_codes(br, o, &lencode, &distcode);
}

// Dekompres `src` ke buffer `dst` berkapasitas `cap`. true bila sukses.
fn bool run(char[] src, char* dst, usz cap, usz* outlen)
{
    BitReader br;
    br.src = src;
    Sink o;
    o.buf = dst;
    o.cap = cap;
    while (true)
    {
        uint last = br.bits(1);
        uint btype = br.bits(2);
        if (br.err) return false;
        int r = 0;
        if (btype == 0) { r = inflate_stored(&br, &o); }
        else if (btype == 1) { r = inflate_fixed(&br, &o); }
        else if (btype == 2) { r = inflate_dynamic(&br, &o); }
        else { return false; }
        if (r != 0) return false;
        if (last == 1) break;
    }
    *outlen = o.pos;
    return true;
}
