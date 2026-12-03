module dexscope::sys;

// ---------------------------------------------------------------------------
//  Binding libc minimal + helper string / byte-reader.
//  Semua pembacaan byte memakai rd16/rd32 yang aman terhadap out-of-bounds,
//  karena sampel malware sering sengaja dibuat malformed.
// ---------------------------------------------------------------------------

extern fn void* c_fopen(char* path, char* mode) @cname("fopen");
extern fn usz c_fread(void* buf, usz size, usz n, void* f) @cname("fread");
extern fn usz c_fwrite(void* buf, usz size, usz n, void* f) @cname("fwrite");
extern fn CInt c_fseek(void* f, CLong off, CInt whence) @cname("fseek");
extern fn CLong c_ftell(void* f) @cname("ftell");
extern fn CInt c_fclose(void* f) @cname("fclose");
extern fn void* c_calloc(usz n, usz size) @cname("calloc");
extern fn char* c_getenv(char* name) @cname("getenv");
extern fn void c_free(void* p) @cname("free");
extern fn void* c_popen(char* cmd, char* mode) @cname("popen");
extern fn CInt c_pclose(void* f) @cname("pclose");
extern fn char* c_fgets(char* buf, CInt n, void* f) @cname("fgets");

fn usz str_size()
{
    String[2] t;
    return (usz)&t[1] - (usz)&t[0];
}

fn char* alloc(usz n)
{
    return (char*)c_calloc(n + 1, 1);
}

fn char[] read_file(char* path)
{
    char[] none;
    void* f = c_fopen(path, "rb");
    if (f == null) return none;
    c_fseek(f, 0, 2);
    CLong n = c_ftell(f);
    c_fseek(f, 0, 0);
    if (n <= 0)
    {
        c_fclose(f);
        return none;
    }
    char* buf = alloc((usz)n);
    usz got = c_fread(buf, 1, (usz)n, f);
    c_fclose(f);
    return buf[0:got];
}

fn bool write_file(char* path, char[] data)
{
    void* f = c_fopen(path, "wb");
    if (f == null) return false;
    usz w = c_fwrite(data.ptr, 1, data.len, f);
    c_fclose(f);
    return w == data.len;
}

// ---- byte readers (little endian, bounds-safe) -----------------------------

fn uint rd16(char[] d, usz off) @inline
{
    if (off > d.len || d.len - off < 2) return 0;
    return (uint)d[off] | ((uint)d[off + 1] << 8);
}

fn uint rd32(char[] d, usz off) @inline
{
    if (off > d.len || d.len - off < 4) return 0;
    return (uint)d[off] | ((uint)d[off + 1] << 8) | ((uint)d[off + 2] << 16) | ((uint)d[off + 3] << 24);
}

// ---- string helpers --------------------------------------------------------

fn String view(char* p, usz n)
{
    char[] s = p[0:n];
    return (String)s;
}

fn String dup(char[] src)
{
    char* dst = alloc(src.len);
    for (usz i = 0; i < src.len; i++) dst[i] = src[i];
    return view(dst, src.len);
}

fn char lc(char c) @inline
{
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

fn bool eq(String a, String b)
{
    if (a.len != b.len) return false;
    for (usz i = 0; i < a.len; i++) if (a[i] != b[i]) return false;
    return true;
}

fn bool starts(String s, String p)
{
    if (p.len > s.len) return false;
    for (usz i = 0; i < p.len; i++) if (s[i] != p[i]) return false;
    return true;
}

fn bool ends(String s, String p)
{
    if (p.len > s.len) return false;
    usz off = s.len - p.len;
    for (usz i = 0; i < p.len; i++) if (s[off + i] != p[i]) return false;
    return true;
}

fn bool has(String s, String needle)
{
    if (needle.len == 0) return true;
    if (needle.len > s.len) return false;
    usz last = s.len - needle.len;
    for (usz i = 0; i <= last; i++)
    {
        usz k = 0;
        while (k < needle.len && s[i + k] == needle[k]) k++;
        if (k == needle.len) return true;
    }
    return false;
}

// case-insensitive; needle harus sudah huruf kecil
fn bool ihas(String s, String needle)
{
    if (needle.len == 0) return true;
    if (needle.len > s.len) return false;
    usz last = s.len - needle.len;
    for (usz i = 0; i <= last; i++)
    {
        usz k = 0;
        while (k < needle.len && lc(s[i + k]) == needle[k]) k++;
        if (k == needle.len) return true;
    }
    return false;
}

fn bool has_char(String s, char c)
{
    for (usz i = 0; i < s.len; i++) if (s[i] == c) return true;
    return false;
}

fn String cat(String... parts)
{
    usz total = 0;
    foreach (p : parts) total += p.len;
    char* dst = alloc(total);
    usz w = 0;
    foreach (p : parts)
    {
        for (usz i = 0; i < p.len; i++)
        {
            dst[w] = p[i];
            w++;
        }
    }
    return view(dst, total);
}

fn String strip_prefix(String s, String p)
{
    if (!starts(s, p)) return s;
    return view(s.ptr + p.len, s.len - p.len);
}

fn String after_last(String s, char c)
{
    usz start = 0;
    for (usz i = 0; i < s.len; i++) if (s[i] == c) start = i + 1;
    return view(s.ptr + start, s.len - start);
}

// "Landroid/telephony/SmsManager;" -> "SmsManager"
fn String simple_class(String desc)
{
    usz end = desc.len;
    if (end > 0 && desc[end - 1] == ';') end--;
    usz start = 0;
    if (end > 0 && desc[0] == 'L') start = 1;
    for (usz i = start; i < end; i++) if (desc[i] == '/') start = i + 1;
    return view(desc.ptr + start, end - start);
}

// ---- UTF-8 aman untuk terminal --------------------------------------------

fn usz cp_len(String s, usz i)
{
    char c = s[i];
    usz n = 1;
    if (c >= 0xF0 && c < 0xF8) { n = 4; }
    else if (c >= 0xE0 && c < 0xF0) { n = 3; }
    else if (c >= 0xC2 && c < 0xE0) { n = 2; }
    if (n == 1) return 1;
    if (i + n > s.len) return 1;
    for (usz k = 1; k < n; k++) if ((s[i + k] & 0xC0) != 0x80) return 1;
    return n;
}

fn usz vis_len(String s)
{
    usz n = 0;
    usz i = 0;
    while (i < s.len)
    {
        i += cp_len(s, i);
        n++;
    }
    return n;
}

// Sanitasi string tak tepercaya (dari sampel) sebelum dicetak:
// buang control char / ESC (anti terminal-escape-injection) + potong dengan "…".
fn String clean(String s, usz maxcols)
{
    usz total = vis_len(s);
    usz limit = total;
    if (total > maxcols) limit = maxcols > 0 ? maxcols - 1 : 0;
    char* dst = alloc(s.len * 3 + 8);
    usz w = 0;
    usz i = 0;
    usz cols = 0;
    while (i < s.len && cols < limit)
    {
        char c = s[i];
        usz n = cp_len(s, i);
        bool bad = c < 0x20 || c == 0x7f || (c >= 0x80 && n == 1);
        if (n == 2 && c == 0xC2 && s[i + 1] < 0xA0) bad = true;   // C1 control (mis. CSI U+009B)
        if (bad)
        {
            dst[w] = '?';
            w++;
            i++;
        }
        else
        {
            for (usz k = 0; k < n; k++)
            {
                dst[w] = s[i + k];
                w++;
            }
            i += n;
        }
        cols++;
    }
    if (total > maxcols && maxcols > 0)
    {
        dst[w] = 0xE2;
        dst[w + 1] = 0x80;
        dst[w + 2] = 0xA6;
        w += 3;
    }
    return view(dst, w);
}

fn usz put_utf8(char* dst, uint cp)
{
    if (cp < 0x80)
    {
        dst[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800)
    {
        dst[0] = (char)(0xC0 | (cp >> 6));
        dst[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000)
    {
        dst[0] = (char)(0xE0 | (cp >> 12));
        dst[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    dst[0] = (char)(0xF0 | (cp >> 18));
    dst[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    dst[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    dst[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

// ---- angka -> string --------------------------------------------------------

fn String utoa(ulong v, bool commas)
{
    char[40] tmp;
    usz n = 0;
    if (v == 0)
    {
        tmp[0] = '0';
        n = 1;
    }
    uint digits = 0;
    while (v > 0)
    {
        if (commas && digits > 0 && digits % 3 == 0)
        {
            tmp[n] = ',';
            n++;
        }
        tmp[n] = (char)('0' + (uint)(v % 10));
        n++;
        v /= 10;
        digits++;
    }
    char* dst = alloc(n);
    for (usz i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
    return view(dst, n);
}

fn String itoa(int v)
{
    if (v >= 0) return utoa((ulong)v, false);
    ulong mag = (ulong)(-(long)v);
    return cat("-", utoa(mag, false));
}

fn String htoa(ulong v, uint width)
{
    char* dst = alloc(width);
    for (uint i = 0; i < width; i++)
    {
        uint shift = (width - 1 - i) * 4;
        uint nib = (uint)((v >> shift) & 0xF);
        if (nib < 10) { dst[i] = (char)('0' + nib); }
        else { dst[i] = (char)('a' + (nib - 10)); }
    }
    return view(dst, width);
}

fn uint atou(String s)
{
    uint v = 0;
    for (usz i = 0; i < s.len; i++)
    {
        if (s[i] < '0' || s[i] > '9') break;
        v = v * 10 + (uint)(s[i] - '0');
    }
    return v;
}

fn String fmt_unit(ulong b, ulong unit, String suffix)
{
    ulong whole = b / unit;
    ulong frac = (b % unit) * 100 / unit;
    String fs = utoa(frac, false);
    if (frac < 10) fs = cat("0", fs);
    return cat(utoa(whole, true), ".", fs, suffix);
}

fn String fmt_size(ulong b)
{
    if (b < 1024) return cat(utoa(b, false), " B");
    if (b < 1048576) return fmt_unit(b, 1024, " KB");
    return fmt_unit(b, 1048576, " MB");
}


fn String clone_str(String s)
{
    char* dst = alloc(s.len);
    for (usz i = 0; i < s.len; i++) dst[i] = s[i];
    return view(dst, s.len);
}

// case-insensitive suffix test; suffix must be lowercase
fn bool ends_ci(String s, String suffix)
{
    if (suffix.len > s.len) return false;
    usz off = s.len - suffix.len;
    for (usz i = 0; i < suffix.len; i++) if (lc(s[off + i]) != suffix[i]) return false;
    return true;
}

// Lists APK/XAPK/APKS files in a directory (Linux/macOS: uses `find`).
fn uint list_dir(String dir, String* dst, uint cap)
{
    if (has_char(dir, '\'') || cap == 0) return 0;
    String cmd = cat("find '", dir, "' -maxdepth 1 -type f \\( -iname '*.apk' -o -iname '*.xapk' -o -iname '*.apks' -o -iname '*.apkm' \\) 2>/dev/null | sort");
    void* f = c_popen(cmd.ptr, "r");
    if (f == null) return 0;
    char[2048] line;
    uint n = 0;
    while (n < cap && c_fgets(&line[0], 2048, f) != null)
    {
        usz len = 0;
        while (len < 2048 && line[len] != 0 && line[len] != '\n') len++;
        if (len == 0) continue;
        dst[n] = dup(line[0:len]);
        n++;
    }
    c_pclose(f);
    return n;
}
