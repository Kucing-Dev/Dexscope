module dexscope;
import std::io;
import dexscope::sys;
import dexscope::ui;
import dexscope::zip;
import dexscope::axml;
import dexscope::analyzer;
import dexscope::report;

fn void usage()
{
    ui::banner();
    ui::nl();
    io::print("  ");
    ui::put(ui::C_TEXT, "PENGGUNAAN");
    ui::nl();
    io::print("    dexscope <file.apk> [opsi]\n\n");
    io::print("  ");
    ui::put(ui::C_TEXT, "OPSI");
    ui::nl();
    String[*] flags = { "-m, --manifest", "-s, --strings", "-j, --json", "-x, --extract <entri>", "-o <berkas>", "    --no-color", "-h, --help" };
    String[*] descs = {
        "dump AndroidManifest.xml hasil dekode (XML berwarna)",
        "tampilkan seluruh IOC dari string pool",
        "keluaran JSON (untuk pipeline / SIEM)",
        "ekstrak satu entri APK (mis. classes.dex) tanpa unzip",
        "berkas tujuan untuk --extract",
        "matikan warna (juga otomatis bila env NO_COLOR diset)",
        "tampilkan bantuan ini"
    };
    for (usz i = 0; i < flags.len; i++)
    {
        io::print("    ");
        ui::cell(ui::C_ACCENT, flags[i], 24);
        ui::put(ui::C_DIM, descs[i]);
        ui::nl();
    }
    ui::nl();
}

fn int main(String[] args)
{
    String path;
    String xname;
    String opath;
    bool want_manifest = false;
    bool all_strings = false;
    bool json = false;
    bool help = false;

    if (sys::c_getenv("NO_COLOR") != null) ui::g_color = false;

    for (usz i = 1; i < args.len; i++)
    {
        String a = args[i];
        if (sys::eq(a, "-m") || sys::eq(a, "--manifest")) { want_manifest = true; }
        else if (sys::eq(a, "-s") || sys::eq(a, "--strings")) { all_strings = true; }
        else if (sys::eq(a, "-j") || sys::eq(a, "--json")) { json = true; }
        else if (sys::eq(a, "--no-color")) { ui::g_color = false; }
        else if (sys::eq(a, "-h") || sys::eq(a, "--help")) { help = true; }
        else if (sys::eq(a, "-x") || sys::eq(a, "--extract"))
        {
            if (i + 1 < args.len) { i++; xname = args[i]; }
        }
        else if (sys::eq(a, "-o"))
        {
            if (i + 1 < args.len) { i++; opath = args[i]; }
        }
        else { path = a; }
    }

    if (help || path.len == 0)
    {
        usage();
        return help ? 0 : 1;
    }
    if (json)
    {
        ui::g_color = false;
        ui::g_quiet = true;
    }
    else { ui::banner(); }

    char[] data = sys::read_file(path.ptr);
    if (data.len == 0)
    {
        ui::nl();
        ui::fail("Tidak dapat membaca berkas (tidak ada / kosong / tanpa izin).");
        return 1;
    }

    // ---- mode ekstraksi entri ----
    if (xname.len > 0)
    {
        zip::Zip z;
        if (!zip::open(&z, data)) { ui::fail(z.error); return 1; }
        zip::ZipEntry* e = zip::find(&z, xname);
        if (e == null) { ui::fail("Entri tidak ditemukan di arsip."); return 1; }
        char[] buf = zip::extract(&z, e, 512 * 1024 * 1024);
        if (buf.len == 0) { ui::fail("Gagal mengekstrak entri."); return 1; }
        if (opath.len == 0) { ui::fail("Tentukan berkas tujuan dengan -o <berkas>."); return 1; }
        if (!sys::write_file(opath.ptr, buf)) { ui::fail("Gagal menulis berkas tujuan."); return 1; }
        ui::nl();
        ui::step(sys::cat("Diekstrak ", sys::fmt_size(buf.len), " -> ", opath));
        return 0;
    }

    if (!json) ui::nl();
    bool ok = analyzer::run(data, path);
    if (!ok)
    {
        if (json) { report::json(); }
        else
        {
            ui::nl();
            ui::fail(analyzer::g_zip.error);
        }
        return 2;
    }

    if (json)
    {
        report::json();
        return 0;
    }
    if (want_manifest)
    {
        if (analyzer::g_man_raw.len == 0)
        {
            ui::fail("Manifest tidak tersedia untuk di-dump.");
        }
        else
        {
            ui::section("ANDROIDMANIFEST.XML  (hasil dekode)");
            axml::Manifest scratch;
            axml::parse(analyzer::g_man_raw, &scratch, true);
            ui::endcap();
        }
    }
    report::full(all_strings);
    ui::nl();
    return 0;
}
