module dexscope::batch;
import std::io;
import dexscope::sys;
import dexscope::ui;
import dexscope::rules;
import dexscope::analyzer;

// ---------------------------------------------------------------------------
//  Batch mode: scan many APK / XAPK / APKS files (or a whole folder) and print a
//  ranked summary table.
// ---------------------------------------------------------------------------

struct Row
{
    String file;
    String pkg;
    String profile;
    String sha;
    String verdict;
    uint score;
    int pmax;
    uint nfind;
    ulong size;
    bool ok;
}

Row[512] g_rows;
uint g_nrows;

fn bool is_apk_ext(String s)
{
    return sys::ends_ci(s, ".apk") || sys::ends_ci(s, ".xapk") || sys::ends_ci(s, ".apks") || sys::ends_ci(s, ".apkm");
}

fn uint expand(String* targets, uint n, String* files, uint cap)
{
    uint nf = 0;
    for (uint i = 0; i < n; i++)
    {
        String t = targets[i];
        if (is_apk_ext(t))
        {
            if (nf < cap)
            {
                files[nf] = t;
                nf++;
            }
        }
        else if (nf < cap)
        {
            nf += sys::list_dir(t, &files[nf], cap - nf);
        }
    }
    return nf;
}

fn int score_col(uint score)
{
    if (score >= 70) return ui::C_CRIT;
    if (score >= 45) return ui::C_BAD;
    if (score >= 20) return ui::C_WARN;
    return ui::C_GOOD;
}

fn String class_label(int pmax)
{
    if (pmax >= 4) return "CRITICAL";
    if (pmax == 3) return "HIGH";
    if (pmax == 2) return "MEDIUM";
    if (pmax >= 0) return "LOW";
    return "NONE";
}

fn uint rank(Row* r)
{
    if (!r.ok) return 0;
    return r.score + 1;
}

fn void print_table()
{
    for (uint i = 1; i < g_nrows; i++)
    {
        uint j = i;
        while (j > 0 && rank(&g_rows[j]) > rank(&g_rows[j - 1]))
        {
            Row t = g_rows[j];
            g_rows[j] = g_rows[j - 1];
            g_rows[j - 1] = t;
            j--;
        }
    }

    ui::section("BATCH SUMMARY");
    ui::bar();
    ui::cellr(ui::C_DIM, "#", 3);
    io::print("  ");
    ui::cell(ui::C_DIM, "FILE", 24);
    ui::cell(ui::C_DIM, "PACKAGE", 26);
    ui::cellr(ui::C_DIM, "SCORE", 5);
    io::print("  ");
    ui::cell(ui::C_DIM, "VERDICT", 17);
    ui::nl();

    uint crit = 0;
    uint high = 0;
    uint med = 0;
    uint low = 0;
    uint failed = 0;
    for (uint i = 0; i < g_nrows; i++)
    {
        Row* r = &g_rows[i];
        ui::gap();
        ui::bar();
        ui::cellr(ui::C_DIM, sys::utoa((ulong)(i + 1), false), 3);
        io::print("  ");
        ui::cell(ui::C_TEXT, r.file, 24);
        ui::cell(ui::C_DIM, r.pkg, 26);
        if (!r.ok)
        {
            failed++;
            ui::cellr(ui::C_DIM, "-", 5);
            io::print("  ");
            ui::cell(ui::C_DIM, r.verdict, 17);
            ui::nl();
            continue;
        }
        int c = score_col(r.score);
        ui::cellr(c, sys::utoa((ulong)r.score, false), 5);
        io::print("  ");
        ui::cell(c, r.verdict, 17);
        ui::nl();
        ui::bar();
        io::print("      ");
        ui::put(ui::C_DIM, "└ ");
        ui::put(c, class_label(r.pmax));
        String prof = r.profile;
        if (prof.len == 0) prof = "no malware profile";
        ui::put(ui::C_DIM, sys::clean(sys::cat("  ·  ", prof, "  ·  ", sys::utoa((ulong)r.nfind, false), " findings  ·  ", sys::fmt_size(r.size), "  ·  sha ", r.sha), 70));
        ui::nl();
        if (r.pmax >= 4)
        {
            crit++;
        }
        else if (r.pmax == 3)
        {
            high++;
        }
        else if (r.pmax == 2)
        {
            med++;
        }
        else
        {
            low++;
        }
    }
    ui::gap();
    ui::bar();
    ui::put(ui::C_TEXT, sys::cat(sys::utoa((ulong)g_nrows, false), " samples"));
    ui::put(ui::C_DIM, "  ·  ");
    ui::put(ui::C_CRIT, sys::cat(sys::utoa((ulong)crit, false), " critical"));
    ui::put(ui::C_DIM, "  ·  ");
    ui::put(ui::C_BAD, sys::cat(sys::utoa((ulong)high, false), " high"));
    ui::put(ui::C_DIM, "  ·  ");
    ui::put(ui::C_WARN, sys::cat(sys::utoa((ulong)med, false), " medium"));
    ui::put(ui::C_DIM, "  ·  ");
    ui::put(ui::C_GOOD, sys::cat(sys::utoa((ulong)low, false), " low / clean"));
    ui::put(ui::C_DIM, sys::cat("  ·  ", sys::utoa((ulong)failed, false), " failed"));
    ui::nl();
    ui::endcap();
}

fn int run(String* targets, uint n)
{
    String[512] files;
    uint nf = expand(targets, n, &files[0], 512);
    if (nf == 0)
    {
        ui::nl();
        ui::fail("No APK / XAPK / APKS files found.");
        return 1;
    }
    ui::nl();
    for (uint i = 0; i < nf; i++)
    {
        String path = files[i];
        String name = sys::after_last(path, '/');
        io::print("  ");
        ui::put(ui::C_DIM, sys::cat("[", sys::utoa((ulong)(i + 1), false), "/", sys::utoa((ulong)nf, false), "] "));
        ui::put(ui::C_TEXT, sys::clean(name, 60));
        ui::nl();

        Row* r = &g_rows[g_nrows];
        g_nrows++;
        r.file = name;
        r.pkg = "-";
        r.pmax = -1;
        char[] data = sys::read_file(path.ptr);
        if (data.len == 0)
        {
            r.verdict = "UNREADABLE";
            continue;
        }
        r.size = data.len;
        analyzer::reset();
        bool ok = analyzer::run(data, path);
        r.ok = ok;
        if (ok)
        {
            r.score = rules::score();
            r.verdict = rules::verdict(r.score);
            r.pmax = analyzer::g_profile_max;
            r.profile = analyzer::g_profile_top;
            r.nfind = rules::g_nfind;
            r.sha = sys::view(analyzer::g_sha.ptr, 12);
            if (analyzer::g_man.package.len > 0) r.pkg = sys::clone_str(analyzer::g_man.package);
        }
        else
        {
            r.verdict = "NOT AN APK";
        }
        analyzer::release();
        sys::c_free(data.ptr);
    }
    print_table();
    return 0;
}
