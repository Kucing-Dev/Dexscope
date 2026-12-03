module dexscope::axml;
import dexscope::sys;
import dexscope::ui;

// ---------------------------------------------------------------------------
//  Parser Android Binary XML (AXML) — dekode AndroidManifest.xml langsung dari APK.
//  Tahan terhadap manifest yang dikaburkan: nama atribut dipulihkan lewat
//  tabel resource-ID bila string pool-nya dikosongkan.
// ---------------------------------------------------------------------------

const uint MAX_PERMS = 1024;
const uint MAX_COMPS = 2048;
const uint MAX_FEATS = 256;
const uint NONE_IDX = 0xFFFFFFFF;

struct Component
{
    String kind;
    String name;
    String permission;
    String exported;
    uint nactions;
    String[12] actions;
    uint prio;
    bool launcher;
    bool has_filter;
}

struct Manifest
{
    bool ok;
    String package;
    String version_name;
    String version_code;
    String min_sdk;
    String target_sdk;
    String app_label;
    String app_name;
    String debuggable;
    String allow_backup;
    String cleartext;
    String* perms;
    uint nperms;
    String* features;
    uint nfeatures;
    Component* comps;
    uint ncomps;
    bool has_launcher;
    uint anomalies;
    uint obf_attrs;
    uint nstrings;
}

struct Parser
{
    char[] d;
    String* pool;
    uint npool;
    uint* resmap;
    uint nres;
    uint anomalies;
}

struct State
{
    Component* cur;
    bool in_filter;
    uint depth;
}

fn usz comp_size()
{
    Component[2] t;
    return (usz)&t[1] - (usz)&t[0];
}

fn String Parser.str(&self, uint idx)
{
    String none;
    if (idx >= self.npool)
    {
        if (idx != NONE_IDX) self.anomalies++;
        return none;
    }
    return self.pool[idx];
}

fn String res_name(uint id)
{
    if (id == 0x01010003) return "name";
    if (id == 0x0101021b) return "versionCode";
    if (id == 0x0101021c) return "versionName";
    if (id == 0x0101020c) return "minSdkVersion";
    if (id == 0x01010270) return "targetSdkVersion";
    if (id == 0x01010010) return "exported";
    if (id == 0x0101000f) return "debuggable";
    if (id == 0x01010280) return "allowBackup";
    if (id == 0x010104ec) return "usesCleartextTraffic";
    if (id == 0x01010001) return "label";
    if (id == 0x01010006) return "permission";
    if (id == 0x0101001c) return "priority";
    if (id == 0x0101000e) return "enabled";
    return "";
}

fn bool is_comp(String n)
{
    return sys::eq(n, "activity") || sys::eq(n, "activity-alias") || sys::eq(n, "service")
        || sys::eq(n, "receiver") || sys::eq(n, "provider");
}

fn String read_utf16(char[] d, usz sp, usz limit)
{
    if (sp + 2 > limit) return "";
    uint n = sys::rd16(d, sp);
    sp += 2;
    if ((n & 0x8000) != 0)
    {
        n = ((n & 0x7FFF) << 16) | sys::rd16(d, sp);
        sp += 2;
    }
    if (sp > limit) return "";
    if (sp + (usz)n * 2 > limit) n = (uint)((limit - sp) / 2);
    char* dst = sys::alloc((usz)n * 3 + 4);
    usz w = 0;
    for (uint i = 0; i < n; i++)
    {
        uint c = sys::rd16(d, sp + (usz)i * 2);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n)
        {
            uint c2 = sys::rd16(d, sp + (usz)(i + 1) * 2);
            if (c2 >= 0xDC00 && c2 < 0xE000)
            {
                c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
                i++;
            }
        }
        w += sys::put_utf8(dst + w, c);
    }
    return sys::view(dst, w);
}

fn String read_utf8(char[] d, usz sp, usz limit)
{
    if (sp + 2 > limit) return "";
    uint n = d[sp];
    sp++;
    if ((n & 0x80) != 0)
    {
        n = ((n & 0x7F) << 8) | d[sp];
        sp++;
    }
    if (sp >= limit) return "";
    uint bl = d[sp];
    sp++;
    if ((bl & 0x80) != 0)
    {
        if (sp >= limit) return "";
        bl = ((bl & 0x7F) << 8) | d[sp];
        sp++;
    }
    if (sp > limit) return "";
    if (sp + bl > limit) bl = (uint)(limit - sp);
    return sys::dup(d[sp : bl]);
}

fn void read_pool(Parser* ps, usz pos, uint hs, usz cs)
{
    char[] d = ps.d;
    uint sc = sys::rd32(d, pos + 8);
    uint flags = sys::rd32(d, pos + 16);
    uint sstart = sys::rd32(d, pos + 20);
    bool utf8 = (flags & 0x100) != 0;
    usz limit = pos + cs;
    usz tab = pos + hs;
    if (tab > limit) return;
    usz maxcount = (limit - tab) / 4;
    if (sc > maxcount)
    {
        ps.anomalies++;
        sc = (uint)maxcount;
    }
    if (sc > 500000) sc = 500000;
    ps.pool = (String*)sys::alloc((usz)sc * sys::str_size());
    ps.npool = sc;
    for (uint i = 0; i < sc; i++)
    {
        uint so = sys::rd32(d, tab + (usz)i * 4);
        usz sp = pos + sstart + so;
        if (sp >= limit)
        {
            ps.anomalies++;
            continue;
        }
        if (utf8) { ps.pool[i] = read_utf8(d, sp, limit); }
        else { ps.pool[i] = read_utf16(d, sp, limit); }
    }
}

fn void read_resmap(Parser* ps, usz pos, uint hs, usz cs)
{
    usz n = (cs > hs) ? (cs - hs) / 4 : 0;
    if (n > 500000) n = 500000;
    ps.resmap = (uint*)sys::alloc(n * 4);
    ps.nres = (uint)n;
    for (usz i = 0; i < n; i++) ps.resmap[i] = sys::rd32(ps.d, pos + hs + i * 4);
}

fn String attr_val(Parser* ps, uint raw, uint dt, uint data)
{
    if (raw != NONE_IDX) return ps.str(raw);
    if (dt == 0x03) return ps.str(data);
    if (dt == 0x10) return sys::itoa((int)data);
    if (dt == 0x11) return sys::cat("0x", sys::htoa(data, 8));
    if (dt == 0x12)
    {
        if (data != 0) return "true";
        return "false";
    }
    if (dt == 0x01 || dt == 0x02) return sys::cat("@0x", sys::htoa(data, 8));
    if (dt >= 0x1c && dt <= 0x1f) return sys::cat("#", sys::htoa(data, 8));
    if (dt == 0x04) return sys::cat("float:0x", sys::htoa(data, 8));
    return sys::cat("0x", sys::htoa(data, 8));
}

fn String attr(String* an, String* av, uint n, String key)
{
    for (uint i = 0; i < n; i++)
    {
        if (sys::eq(an[i], key)) return av[i];
    }
    return "";
}

fn void on_start(Parser* ps, Manifest* m, State* st, usz pos, bool dump)
{
    char[] d = ps.d;
    uint nm = sys::rd32(d, pos + 20);
    uint astart = sys::rd16(d, pos + 24);
    uint asize = sys::rd16(d, pos + 26);
    uint acount = sys::rd16(d, pos + 28);
    if (asize < 20) asize = 20;
    String ename = ps.str(nm);

    String[48] an;
    String[48] av;
    bool[48] ans;
    uint n = 0;
    usz ap = pos + 16 + astart;
    for (uint k = 0; k < acount && n < 48; k++)
    {
        usz a = ap + (usz)k * asize;
        if (a + 20 > d.len)
        {
            ps.anomalies++;
            break;
        }
        uint ns = sys::rd32(d, a);
        uint anm = sys::rd32(d, a + 4);
        uint raw = sys::rd32(d, a + 8);
        uint dt = d[a + 15];
        uint data = sys::rd32(d, a + 16);

        String name = ps.str(anm);
        if (anm < ps.nres)
        {
            String rn = res_name(ps.resmap[anm]);
            if (rn.len > 0)
            {
                if (!sys::eq(rn, name)) m.obf_attrs++;
                name = rn;
            }
        }
        an[n] = name;
        av[n] = attr_val(ps, raw, dt, data);
        ans[n] = ns != NONE_IDX;
        n++;
    }

    String nameval = attr(&an[0], &av[0], n, "name");

    if (sys::eq(ename, "manifest"))
    {
        m.package = attr(&an[0], &av[0], n, "package");
        m.version_name = attr(&an[0], &av[0], n, "versionName");
        m.version_code = attr(&an[0], &av[0], n, "versionCode");
    }
    else if (sys::eq(ename, "uses-sdk"))
    {
        m.min_sdk = attr(&an[0], &av[0], n, "minSdkVersion");
        m.target_sdk = attr(&an[0], &av[0], n, "targetSdkVersion");
    }
    else if (sys::eq(ename, "uses-permission") || sys::eq(ename, "uses-permission-sdk-23") || sys::eq(ename, "uses-permission-sdk-m"))
    {
        if (nameval.len > 0 && m.nperms < MAX_PERMS)
        {
            m.perms[m.nperms] = nameval;
            m.nperms++;
        }
    }
    else if (sys::eq(ename, "uses-feature"))
    {
        if (nameval.len > 0 && m.nfeatures < MAX_FEATS)
        {
            m.features[m.nfeatures] = nameval;
            m.nfeatures++;
        }
    }
    else if (sys::eq(ename, "application"))
    {
        m.app_name = nameval;
        m.app_label = attr(&an[0], &av[0], n, "label");
        m.debuggable = attr(&an[0], &av[0], n, "debuggable");
        m.allow_backup = attr(&an[0], &av[0], n, "allowBackup");
        m.cleartext = attr(&an[0], &av[0], n, "usesCleartextTraffic");
    }
    else if (is_comp(ename))
    {
        if (m.ncomps < MAX_COMPS)
        {
            Component* c = &m.comps[m.ncomps];
            m.ncomps++;
            c.kind = ename;
            c.name = nameval;
            c.permission = attr(&an[0], &av[0], n, "permission");
            c.exported = attr(&an[0], &av[0], n, "exported");
            st.cur = c;
        }
        else { st.cur = null; }
    }
    else if (sys::eq(ename, "intent-filter"))
    {
        st.in_filter = true;
        if (st.cur != null)
        {
            st.cur.has_filter = true;
            String pr = attr(&an[0], &av[0], n, "priority");
            if (pr.len > 0) st.cur.prio = sys::atou(pr);
        }
    }
    else if (sys::eq(ename, "action"))
    {
        if (st.cur != null && st.in_filter && st.cur.nactions < 12 && nameval.len > 0)
        {
            st.cur.actions[st.cur.nactions] = nameval;
            st.cur.nactions++;
        }
    }
    else if (sys::eq(ename, "category"))
    {
        if (sys::eq(nameval, "android.intent.category.LAUNCHER"))
        {
            m.has_launcher = true;
            if (st.cur != null) st.cur.launcher = true;
        }
    }

    if (dump) ui::xml_open(st.depth, ename, &an[0], &av[0], &ans[0], n);
    st.depth++;
}

fn void on_end(Parser* ps, State* st, usz pos, bool dump)
{
    String ename = ps.str(sys::rd32(ps.d, pos + 20));
    if (st.depth > 0) st.depth--;
    if (dump) ui::xml_close(st.depth, ename);
    if (is_comp(ename)) { st.cur = null; }
    else if (sys::eq(ename, "intent-filter")) { st.in_filter = false; }
}

fn bool parse(char[] d, Manifest* m, bool dump)
{
    if (d.len < 8 || sys::rd16(d, 0) != 0x0003) return false;
    m.perms = (String*)sys::alloc((usz)MAX_PERMS * sys::str_size());
    m.features = (String*)sys::alloc((usz)MAX_FEATS * sys::str_size());
    m.comps = (Component*)sys::alloc((usz)MAX_COMPS * comp_size());

    Parser ps;
    ps.d = d;
    State st;
    usz total = sys::rd32(d, 4);
    if (total > d.len || total < 8) total = d.len;
    usz pos = sys::rd16(d, 2);
    if (pos < 8) pos = 8;

    while (pos + 8 <= total)
    {
        uint ct = sys::rd16(d, pos);
        uint hs = sys::rd16(d, pos + 2);
        usz cs = sys::rd32(d, pos + 4);
        if (cs < 8 || pos + cs > total)
        {
            ps.anomalies++;
            break;
        }
        if (ct == 0x0001) { read_pool(&ps, pos, hs, cs); }
        else if (ct == 0x0180) { read_resmap(&ps, pos, hs, cs); }
        else if (ct == 0x0102) { on_start(&ps, m, &st, pos, dump); }
        else if (ct == 0x0103) { on_end(&ps, &st, pos, dump); }
        pos += cs;
    }
    m.anomalies = ps.anomalies;
    m.nstrings = ps.npool;
    m.ok = m.package.len > 0 || m.ncomps > 0 || m.nperms > 0;
    return m.ok;
}
