module dexscope::zip;
import dexscope::sys;
import dexscope::inflate;

// ---------------------------------------------------------------------------
//  Pembaca ZIP/APK: EOCD -> central directory -> local header -> inflate.
// ---------------------------------------------------------------------------

struct ZipEntry
{
    String name;
    uint method;
    uint flags;
    uint csize;
    uint usize;
    uint lho;
    uint crc;
}

struct Zip
{
    char[] data;
    ZipEntry* entries;
    uint count;
    uint declared;
    uint cd_offset;
    bool sig_block;       // "APK Sig Block 42" (v2/v3/v4)
    uint dup_names;       // entri bernama sama (teknik evasi parser)
    uint odd_methods;     // metode kompresi bukan 0/8
    uint encrypted;       // entri terenkripsi
    uint bad_headers;     // local header tidak cocok
    String error;
}

fn usz entry_size()
{
    ZipEntry[2] t;
    return (usz)&t[1] - (usz)&t[0];
}

fn bool open(Zip* z, char[] data)
{
    z.data = data;
    if (data.len < 22)
    {
        z.error = "Berkas terlalu kecil untuk menjadi ZIP/APK";
        return false;
    }
    usz lowest = 0;
    if (data.len > 65557) lowest = data.len - 65557;
    usz pos = data.len - 22;
    bool found = false;
    while (true)
    {
        if (sys::rd32(data, pos) == 0x06054b50)
        {
            found = true;
            break;
        }
        if (pos == 0 || pos <= lowest) break;
        pos--;
    }
    if (!found)
    {
        z.error = "End-of-central-directory (EOCD) tidak ditemukan";
        return false;
    }
    uint total = sys::rd16(data, pos + 10);
    uint cdoff = sys::rd32(data, pos + 16);
    z.declared = total;
    z.cd_offset = cdoff;
    if (cdoff >= data.len)
    {
        z.error = "Offset central directory di luar berkas";
        return false;
    }
    z.entries = (ZipEntry*)sys::alloc((usz)(total + 1) * entry_size());

    usz p = cdoff;
    for (uint i = 0; i < total; i++)
    {
        if (sys::rd32(data, p) != 0x02014b50) break;
        uint nlen = sys::rd16(data, p + 28);
        uint elen = sys::rd16(data, p + 30);
        uint clen = sys::rd16(data, p + 32);
        if (p + 46 + nlen > data.len) break;
        ZipEntry* e = &z.entries[z.count];
        e.flags = sys::rd16(data, p + 8);
        e.method = sys::rd16(data, p + 10);
        e.crc = sys::rd32(data, p + 16);
        e.csize = sys::rd32(data, p + 20);
        e.usize = sys::rd32(data, p + 24);
        e.lho = sys::rd32(data, p + 42);
        e.name = sys::dup(data[p + 46 : nlen]);
        if (e.method != 0 && e.method != 8) z.odd_methods++;
        if ((e.flags & 1) != 0) z.encrypted++;
        z.count++;
        p += 46 + (usz)nlen + elen + clen;
    }

    // Signing block magic berada tepat sebelum central directory.
    String magic = "APK Sig Block 42";
    if (cdoff >= 16)
    {
        bool same = true;
        for (usz i = 0; i < 16; i++) if (data[(usz)cdoff - 16 + i] != magic[i]) same = false;
        z.sig_block = same;
    }

    // Deteksi nama ganda (O(n^2) dibatasi agar tetap cepat)
    if (z.count <= 3000)
    {
        for (uint i = 0; i < z.count; i++)
        {
            for (uint j = i + 1; j < z.count; j++)
            {
                if (sys::eq(z.entries[i].name, z.entries[j].name))
                {
                    z.dup_names++;
                    break;
                }
            }
        }
    }
    return true;
}

fn ZipEntry* find(Zip* z, String name)
{
    for (uint i = 0; i < z.count; i++)
    {
        if (sys::eq(z.entries[i].name, name)) return &z.entries[i];
    }
    return null;
}

// Ekstrak entri ke memori. Mengembalikan slice kosong bila gagal / melebihi limit.
fn char[] extract(Zip* z, ZipEntry* e, usz limit)
{
    char[] none;
    if (e.usize > limit) return none;
    if ((e.flags & 1) != 0) return none;
    usz p = e.lho;
    if (sys::rd32(z.data, p) != 0x04034b50)
    {
        z.bad_headers++;
        return none;
    }
    uint nl = sys::rd16(z.data, p + 26);
    uint el = sys::rd16(z.data, p + 28);
    usz start = p + 30 + (usz)nl + el;
    if (start > z.data.len || e.csize > z.data.len - start) return none;
    char[] src = z.data[start : e.csize];
    if (e.method == 0) return src;
    if (e.method != 8) return none;
    if (e.usize == 0) return none;
    char* dst = sys::alloc(e.usize);
    usz got = 0;
    if (!inflate::run(src, dst, e.usize, &got)) return none;
    return dst[0:got];
}
