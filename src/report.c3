module dexscope::report;
import std::io;
import dexscope::sys;
import dexscope::ui;
import dexscope::rules;
import dexscope::zip;
import dexscope::axml;
import dexscope::dex;
import dexscope::analyzer;

fn String dash(String s)
{
    if (s.len == 0) return "-";
    return s;
}

fn String short_perm(String p)
{
    return sys::strip_prefix(p, "android.permission.");
}

// ---------------------------------------------------------------------------

fn void overview()
{
    ui::section("SAMPLE");
    ui::kv("File", analyzer::g_path);
    ui::kv("Size", sys::cat(sys::fmt_size(analyzer::g_size), "  (", sys::utoa(analyzer::g_size, true), " bytes)"));
    ui::kvc("SHA-256", ui::C_ACCENT, analyzer::g_sha);
    if (analyzer::g_bundle)
    {
        ui::kvc("Container", ui::C_VIOLET, sys::cat("Split bundle (XAPK / APKS)  ·  ", sys::utoa(analyzer::g_bundle_total, false), " APKs inside"));
        ui::kv("Analyzing", analyzer::g_inner_name);
        ui::kvc("APK SHA-256", ui::C_ACCENT, analyzer::g_inner_sha);
    }
    if (analyzer::g_zip_ok)
    {
        ui::kv("Archive", sys::cat(sys::utoa(analyzer::g_zip.count, true), " entries  ·  ", sys::utoa(analyzer::g_ndex, false), " DEX  ·  ", sys::utoa(analyzer::g_nso, false), " native libs"));
        if (analyzer::g_nabis > 0)
        {
            String abis = "";
            for (uint i = 0; i < analyzer::g_nabis; i++)
            {
                if (i > 0) abis = sys::cat(abis, ", ");
                abis = sys::cat(abis, analyzer::g_abis[i]);
            }
            ui::kv("ABI", abis);
        }
        String sig = "not found";
        int c = ui::C_WARN;
        if (analyzer::g_sig_v1 && analyzer::g_zip.sig_block) { sig = "v1 (JAR) + v2/v3 (APK Signing Block)"; c = ui::C_GOOD; }
        else if (analyzer::g_sig_v1) { sig = "v1 (JAR) only"; c = ui::C_TEXT; }
        else if (analyzer::g_zip.sig_block) { sig = "v2/v3 (APK Signing Block)"; c = ui::C_GOOD; }
        ui::kvc("Signature", c, sys::cat(sig, "   (presence only, not verified)"));
    }
    ui::endcap();
}

fn void manifest()
{
    axml::Manifest* m = &analyzer::g_man;
    ui::section("ANDROIDMANIFEST.XML");
    if (!m.ok)
    {
        ui::bar();
        ui::put(ui::C_BAD, "Manifest could not be decoded (corrupt / obfuscated)");
        ui::nl();
        ui::endcap();
        return;
    }
    ui::kvc("Package", ui::C_ACCENT, dash(m.package));
    ui::kv("Version", sys::cat(dash(m.version_name), "  (code ", dash(m.version_code), ")"));
    ui::kv("SDK", sys::cat("min ", dash(m.min_sdk), "  ·  target ", dash(m.target_sdk)));
    ui::kv("Application", sys::cat(dash(m.app_name), "   label: ", dash(m.app_label)));
    int fc = ui::C_TEXT;
    if (sys::eq(m.debuggable, "true")) fc = ui::C_WARN;
    ui::kvc("Flags", fc, sys::cat("debuggable=", dash(m.debuggable), "  ·  allowBackup=", dash(m.allow_backup), "  ·  cleartext=", dash(m.cleartext)));

    ui::sub(sys::cat("PERMISSIONS (", sys::utoa(m.nperms, false), ")"));
    bool* matched = (bool*)sys::alloc((usz)m.nperms + 1);
    for (int s = 4; s >= 0; s--)
    {
        for (uint i = 0; i < m.nperms; i++)
        {
            for (uint r = 0; r < rules::PERM_RULES.len; r++)
            {
                rules::PermRule pr = rules::PERM_RULES[r];
                if (pr.sev != s || !sys::eq(m.perms[i], pr.name)) continue;
                matched[i] = true;
                ui::bar();
                ui::badge(s);
                io::print(" ");
                ui::cell(ui::C_TEXT, short_perm(pr.name), 28);
                ui::put(ui::C_DIM, sys::clean(pr.why, ui::WIDTH - 41));
                ui::nl();
            }
        }
    }
    String others = "";
    uint nother = 0;
    for (uint i = 0; i < m.nperms; i++)
    {
        if (matched[i]) continue;
        if (nother > 0) others = sys::cat(others, ", ");
        if (nother < 12) others = sys::cat(others, short_perm(m.perms[i]));
        nother++;
    }
    if (nother > 0)
    {
        ui::bar();
        ui::put(ui::C_DIM, sys::clean(sys::cat("+", sys::utoa(nother, false), " other permissions: ", others), ui::WIDTH - 5));
        ui::nl();
    }

    uint na = 0; uint ns = 0; uint nr = 0; uint np = 0;
    for (uint i = 0; i < m.ncomps; i++)
    {
        String k = m.comps[i].kind;
        if (sys::starts(k, "activity")) { na++; }
        else if (sys::eq(k, "service")) { ns++; }
        else if (sys::eq(k, "receiver")) { nr++; }
        else { np++; }
    }
    ui::sub(sys::cat("COMPONENTS  activity ", sys::utoa(na, false), "  ·  service ", sys::utoa(ns, false), "  ·  receiver ", sys::utoa(nr, false), "  ·  provider ", sys::utoa(np, false)));
    uint shown = 0;
    uint hidden = 0;
    for (uint i = 0; i < m.ncomps; i++)
    {
        axml::Component* c = &m.comps[i];
        bool interesting = c.permission.len > 0 || c.launcher || c.prio > 0;
        if (!interesting && !sys::eq(c.kind, "receiver")) { hidden++; continue; }
        if (shown >= 14) { hidden++; continue; }
        shown++;
        ui::bar();
        ui::put(ui::C_DIM, "├─ ");
        ui::cell(ui::C_VIOLET, c.kind, 9);
        ui::cell(ui::C_TEXT, c.name, 40);
        String extra = "";
        if (c.launcher) extra = "LAUNCHER ";
        if (c.permission.len > 0) extra = sys::cat(extra, short_perm(c.permission), " ");
        if (c.nactions > 0) extra = sys::cat(extra, "⚑ ", sys::after_last(c.actions[0], '.'));
        ui::put(ui::C_WARN, sys::clean(extra, 26));
        ui::nl();
    }
    if (hidden > 0)
    {
        ui::bar();
        ui::put(ui::C_DIM, sys::cat("└─ +", sys::utoa(hidden, false), " more components (use --manifest for the full dump)"));
        ui::nl();
    }
    ui::endcap();
}

fn void dex_section()
{
    ui::section("DEX BYTECODE");
    if (analyzer::g_ndex == 0)
    {
        ui::note("No classes*.dex could be analyzed.");
        ui::endcap();
        return;
    }
    ui::bar();
    ui::cell(ui::C_DIM, "FILE", 14);
    ui::cell(ui::C_DIM, "VER", 5);
    ui::cellr(ui::C_DIM, "SIZE", 10);
    ui::cellr(ui::C_DIM, "CLASSES", 9);
    ui::cellr(ui::C_DIM, "METHODS", 9);
    ui::cellr(ui::C_DIM, "STRINGS", 9);
    io::print("   ");
    ui::cell(ui::C_DIM, "CHECKSUM", 8);
    ui::nl();
    ulong insn = 0; ulong inv = 0; uint code = 0; uint native = 0; uint classes = 0; uint shortn = 0;
    for (uint i = 0; i < analyzer::g_ndex; i++)
    {
        dex::DexInfo* d = &analyzer::g_dex[i];
        ui::bar();
        ui::cell(ui::C_TEXT, d.name, 14);
        ui::cell(ui::C_DIM, sys::utoa(d.version, false), 5);
        ui::cellr(ui::C_TEXT, sys::fmt_size(d.actual_size), 10);
        ui::cellr(ui::C_TEXT, sys::utoa(d.nclasses, true), 9);
        ui::cellr(ui::C_TEXT, sys::utoa(d.nmethods, true), 9);
        ui::cellr(ui::C_TEXT, sys::utoa(d.nstrings, true), 9);
        io::print("   ");
        if (d.adler_ok) { ui::put(ui::C_GOOD, "✔ valid"); }
        else { ui::put(ui::C_BAD, "✘ invalid"); }
        ui::nl();
        insn += d.insn_units; inv += d.invokes; code += d.methods_with_code;
        native += d.native_methods; classes += d.nclasses; shortn += d.short_names;
    }
    ui::gap();
    ui::kv("Bytecode", sys::cat(sys::utoa(code, true), " methods with code  ·  ", sys::utoa(insn, true), " code units  ·  ", sys::utoa(inv, true), " invoke"));
    ui::kv("Native", sys::cat(sys::utoa(native, true), " native (JNI) methods"));
    uint pct = 0;
    if (classes > 0) pct = shortn * 100 / classes;
    ui::bar();
    ui::cell(ui::C_DIM, "Obfuscation", 13);
    ui::gauge(pct, 20);
    io::print("  ");
    ui::put(ui::C_TEXT, sys::cat(sys::utoa(pct, false), "% short class names"));
    ui::nl();
    ui::endcap();
}

fn void api_section()
{
    ui::section("SENSITIVE APIs  (xref from bytecode)");
    bool found_any = false;
    for (int s = 4; s >= 0; s--)
    {
        for (uint r = 0; r < rules::API_RULES.len; r++)
        {
            rules::ApiRule ar = rules::API_RULES[r];
            rules::ApiHit* h = &rules::g_hits[r];
            if (ar.sev != s || h.count == 0) continue;
            if (!found_any)
            {
                ui::bar();
                ui::cell(ui::C_DIM, "SEV", 7);
                ui::cell(ui::C_DIM, "API", 34);
                ui::cell(ui::C_DIM, "CATEGORY", 14);
                ui::cellr(ui::C_DIM, "CALLS", 6);
                io::print("  ");
                ui::cell(ui::C_DIM, "FIRST CALLER", 20);
                ui::nl();
            }
            found_any = true;
            ui::bar();
            ui::badge(s);
            io::print(" ");
            ui::cell(ui::C_TEXT, sys::cat(sys::simple_class(ar.cls), ".", ar.name), 34);
            ui::cell(ui::C_VIOLET, ar.cat, 14);
            ui::cellr(ui::sev_col(s), sys::utoa(h.count, true), 6);
            io::print("  ");
            if (h.ncallers > 0) ui::cell(ui::C_DIM, sys::cat(sys::simple_class(h.ccls[0]), ".", h.cmeth[0]), 20);
            ui::nl();
        }
    }
    if (!found_any) ui::note("No sensitive API calls detected in bytecode.");
    ui::endcap();
}

fn void ioc_section(bool all)
{
    ui::section("INDICATORS / IOCs  (DEX string pool)");
    if (rules::g_nioc == 0)
    {
        ui::note("No notable IOCs.");
        ui::endcap();
        return;
    }
    uint cap = all ? rules::g_nioc : 25;
    if (cap > rules::g_nioc) cap = rules::g_nioc;
    for (int s = 4; s >= 0; s--)
    {
        for (uint i = 0; i < rules::g_nioc && cap > 0; i++)
        {
            rules::Ioc* o = &rules::g_iocs[i];
            if (o.sev != s) continue;
            if (cap == 0) break;
            cap--;
            ui::bar();
            ui::badge(s);
            io::print(" ");
            ui::cell(ui::sev_col(s), o.kind, 26);
            ui::put(ui::C_TEXT, sys::clean(o.value, ui::WIDTH - 40));
            ui::nl();
        }
    }
    ui::note(sys::cat("total ", sys::utoa(rules::g_ioc_total, true), " IOCs found  ·  ", sys::utoa(rules::g_url_total, true), " URLs.  Use --strings for the full list."));
    ui::endcap();
}

fn void findings_section()
{
    ui::section("FINDINGS");
    for (int s = 4; s >= 0; s--)
    {
        for (uint i = 0; i < rules::g_nfind; i++)
        {
            rules::Finding* f = &rules::g_find[i];
            if (f.sev != s) continue;
            ui::bar();
            ui::badge(s);
            io::print(" ");
            ui::cell(ui::C_VIOLET, f.cat, 15);
            ui::put(ui::C_TEXT, sys::clean(f.title, ui::WIDTH - 26));
            ui::nl();
            if (f.detail.len > 0)
            {
                ui::bar();
                io::print("       ");
                ui::put(ui::C_DIM, sys::clean(f.detail, ui::WIDTH - 12));
                ui::nl();
            }
        }
    }
    if (rules::g_nfind == 0) ui::note("No findings.");
    ui::endcap();
}

fn void verdict_section()
{
    uint sc = rules::score();
    ui::section("VERDICT");
    ui::bar();
    ui::cell(ui::C_DIM, "Risk score", 13);
    ui::gauge(sc, 30);
    io::print("  ");
    int c = ui::C_GOOD;
    if (sc >= 70) { c = ui::C_CRIT; }
    else if (sc >= 45) { c = ui::C_BAD; }
    else if (sc >= 20) { c = ui::C_WARN; }
    ui::bold();
    ui::put(c, sys::cat(sys::utoa(sc, false), "/100  ", rules::verdict(sc)));
    ui::nl();
    ui::kv("Findings", sys::cat(sys::utoa(rules::count_sev(4), false), " critical  ·  ", sys::utoa(rules::count_sev(3), false), " high  ·  ", sys::utoa(rules::count_sev(2), false), " medium  ·  ", sys::utoa(rules::count_sev(1), false), " low  ·  ", sys::utoa(rules::count_sev(0), false), " info"));
    if (analyzer::g_nprofiles > 0)
    {
        String ps = "";
        for (uint i = 0; i < analyzer::g_nprofiles; i++)
        {
            if (i > 0) ps = sys::cat(ps, "  ▸ ");
            ps = sys::cat(ps, analyzer::g_profiles[i]);
        }
        ui::kvc("Profiles", ui::C_CRIT, sys::cat("▸ ", ps));
    }
    String kelas = "no malware profile detected";
    int kc = ui::C_GOOD;
    if (analyzer::g_profile_max >= 4)
    {
        kelas = "CRITICAL";
        kc = ui::C_CRIT;
    }
    else if (analyzer::g_profile_max == 3)
    {
        kelas = "HIGH";
        kc = ui::C_BAD;
    }
    else if (analyzer::g_profile_max == 2)
    {
        kelas = "MEDIUM";
        kc = ui::C_WARN;
    }
    else if (analyzer::g_profile_max >= 0)
    {
        kelas = "LOW";
        kc = ui::C_ACCENT;
    }
    ui::kvc("Threat class", kc, kelas);
    ui::gap();
    ui::note("Static heuristics: a high score is a strong indicator, not a final verdict. Manual review / sandboxing recommended.");
    ui::endcap();
}

// ---- JSON ---------------------------------------------------------------------------

fn void jstr(String s)
{
    io::print("\"");
    usz start = 0;
    for (usz i = 0; i < s.len; i++)
    {
        char c = s[i];
        if (c != '"' && c != '\\' && c >= 0x20) continue;
        io::print(sys::view(s.ptr + start, i - start));
        start = i + 1;
        if (c == '"') { io::print("\\\""); }
        else if (c == '\\') { io::print("\\\\"); }
        else { io::print(sys::cat("\\u", sys::htoa(c, 4))); }
    }
    io::print(sys::view(s.ptr + start, s.len - start));
    io::print("\"");
}

fn void jnum(ulong v)
{
    io::print(sys::utoa(v, false));
}

fn void json()
{
    axml::Manifest* m = &analyzer::g_man;
    io::print("{\n  \"file\": "); jstr(analyzer::g_path);
    io::print(",\n  \"size\": "); jnum(analyzer::g_size);
    io::print(",\n  \"sha256\": "); jstr(analyzer::g_sha);
    io::print(",\n  \"package\": "); jstr(m.package);
    io::print(",\n  \"version_name\": "); jstr(m.version_name);
    io::print(",\n  \"min_sdk\": "); jstr(m.min_sdk);
    io::print(",\n  \"target_sdk\": "); jstr(m.target_sdk);
    io::print(",\n  \"permissions\": [");
    for (uint i = 0; i < m.nperms; i++)
    {
        if (i > 0) io::print(", ");
        jstr(m.perms[i]);
    }
    io::print("],\n  \"dex\": [");
    for (uint i = 0; i < analyzer::g_ndex; i++)
    {
        dex::DexInfo* d = &analyzer::g_dex[i];
        if (i > 0) io::print(", ");
        io::print("{\"name\": "); jstr(d.name);
        io::print(", \"classes\": "); jnum(d.nclasses);
        io::print(", \"methods\": "); jnum(d.nmethods);
        if (d.adler_ok) { io::print(", \"checksum_ok\": true}"); }
        else { io::print(", \"checksum_ok\": false}"); }
    }
    io::print("],\n  \"api_hits\": [");
    bool first = true;
    for (uint r = 0; r < rules::API_RULES.len; r++)
    {
        if (rules::g_hits[r].count == 0) continue;
        if (!first) io::print(", ");
        first = false;
        io::print("{\"api\": "); jstr(sys::cat(rules::API_RULES[r].cls, "->", rules::API_RULES[r].name));
        io::print(", \"count\": "); jnum(rules::g_hits[r].count);
        io::print("}");
    }
    io::print("],\n  \"iocs\": [");
    for (uint i = 0; i < rules::g_nioc; i++)
    {
        if (i > 0) io::print(", ");
        io::print("{\"kind\": "); jstr(rules::g_iocs[i].kind);
        io::print(", \"value\": "); jstr(rules::g_iocs[i].value);
        io::print("}");
    }
    io::print("],\n  \"findings\": [");
    for (uint i = 0; i < rules::g_nfind; i++)
    {
        rules::Finding* f = &rules::g_find[i];
        if (i > 0) io::print(",");
        io::print("\n    {\"severity\": "); jstr(ui::sev_label(f.sev));
        io::print(", \"category\": "); jstr(f.cat);
        io::print(", \"title\": "); jstr(f.title);
        io::print(", \"detail\": "); jstr(f.detail);
        io::print("}");
    }
    uint sc = rules::score();
    io::print("\n  ],\n  \"score\": "); jnum(sc);
    io::print(",\n  \"verdict\": "); jstr(rules::verdict(sc));
    io::print("\n}\n");
}

fn void full(bool all_strings)
{
    overview();
    manifest();
    dex_section();
    api_section();
    ioc_section(all_strings);
    findings_section();
    verdict_section();
}
