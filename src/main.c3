module dexscope;
import std::io;
import dexscope::sys;
import dexscope::ui;
import dexscope::zip;
import dexscope::axml;
import dexscope::analyzer;
import dexscope::report;
import dexscope::disasm;
import dexscope::batch;

fn void usage()
{
    ui::banner();
    ui::nl();
    io::print("  ");
    ui::put(ui::C_TEXT, "USAGE");
    ui::nl();
    io::print("    dexscope <file.apk|.xapk|.apks> [options]\n");
    io::print("    dexscope -b <folder | file...>\n\n");
    io::print("  ");
    ui::put(ui::C_TEXT, "OPTIONS");
    ui::nl();
    String[*] flags = {
        "-m, --manifest",
        "-s, --strings",
        "-d, --disasm <filter>",
        "-n, --limit <N>",
        "-c, --classes <filter>",
        "-b, --batch",
        "-j, --json",
        "-x, --extract <entry>",
        "-o <file>",
        "    --no-color",
        "-h, --help"
    };
    String[*] descs = {
        "dump the decoded AndroidManifest.xml (colorized)",
        "show every IOC from the DEX string pool",
        "disassemble methods whose Lcls;->name contains <filter>",
        "max methods to disassemble (default 20)",
        "list classes matching <filter> ('all' lists everything)",
        "scan a folder or many files and print a ranked summary",
        "JSON output for pipelines / SIEM",
        "extract one entry from the archive (e.g. classes.dex)",
        "output file for --extract",
        "disable colors (also honors the NO_COLOR env var)",
        "show this help"
    };
    for (usz i = 0; i < flags.len; i++)
    {
        io::print("    ");
        ui::cell(ui::C_ACCENT, flags[i], 24);
        ui::put(ui::C_DIM, descs[i]);
        ui::nl();
    }
    ui::nl();
    io::print("  ");
    ui::put(ui::C_TEXT, "EXAMPLES");
    ui::nl();
    io::print("    dexscope app.apk -m\n");
    io::print("    dexscope app.apk -d sendTextMessage -n 5\n");
    io::print("    dexscope bundle.xapk\n");
    io::print("    dexscope -b ~/samples\n\n");
}

fn int main(String[] args)
{
    String[512] pos;
    uint npos = 0;
    String xname;
    String opath;
    String dfilter;
    String cfilter;
    String unknown;
    uint limit = 20;
    bool want_manifest = false;
    bool all_strings = false;
    bool json = false;
    bool help = false;
    bool want_disasm = false;
    bool want_classes = false;
    bool batch_mode = false;

    if (sys::c_getenv("NO_COLOR") != null) ui::g_color = false;

    for (usz i = 1; i < args.len; i++)
    {
        String a = args[i];
        if (sys::eq(a, "-m") || sys::eq(a, "--manifest"))
        {
            want_manifest = true;
        }
        else if (sys::eq(a, "-s") || sys::eq(a, "--strings"))
        {
            all_strings = true;
        }
        else if (sys::eq(a, "-j") || sys::eq(a, "--json"))
        {
            json = true;
        }
        else if (sys::eq(a, "-b") || sys::eq(a, "--batch"))
        {
            batch_mode = true;
        }
        else if (sys::eq(a, "--no-color"))
        {
            ui::g_color = false;
        }
        else if (sys::eq(a, "-h") || sys::eq(a, "--help"))
        {
            help = true;
        }
        else if (sys::eq(a, "-d") || sys::eq(a, "--disasm"))
        {
            if (i + 1 < args.len)
            {
                i++;
                dfilter = args[i];
                want_disasm = true;
            }
        }
        else if (sys::eq(a, "-c") || sys::eq(a, "--classes"))
        {
            if (i + 1 < args.len)
            {
                i++;
                cfilter = args[i];
                want_classes = true;
            }
        }
        else if (sys::eq(a, "-n") || sys::eq(a, "--limit"))
        {
            if (i + 1 < args.len)
            {
                i++;
                limit = sys::atou(args[i]);
                if (limit == 0) limit = 20;
            }
        }
        else if (sys::eq(a, "-x") || sys::eq(a, "--extract"))
        {
            if (i + 1 < args.len)
            {
                i++;
                xname = args[i];
            }
        }
        else if (sys::eq(a, "-o"))
        {
            if (i + 1 < args.len)
            {
                i++;
                opath = args[i];
            }
        }
        else if (a.len > 1 && a[0] == '-')
        {
            unknown = a;
        }
        else if (npos < 512)
        {
            pos[npos] = a;
            npos++;
        }
    }

    if (unknown.len > 0)
    {
        ui::banner();
        ui::nl();
        ui::fail(sys::cat("Unknown option: ", sys::clean(unknown, 40), "   (try --help)"));
        return 1;
    }
    if (help || npos == 0)
    {
        usage();
        if (help) return 0;
        return 1;
    }

    if (batch_mode)
    {
        ui::g_quiet = true;
        ui::banner();
        return batch::run(&pos[0], npos);
    }

    String path = pos[0];
    if (json)
    {
        ui::g_color = false;
        ui::g_quiet = true;
    }
    else
    {
        ui::banner();
    }

    char[] data = sys::read_file(path.ptr);
    if (data.len == 0)
    {
        ui::nl();
        ui::fail("Cannot read the file (missing, empty, or no permission).");
        return 1;
    }

    // ---- entry extraction mode ----
    if (xname.len > 0)
    {
        zip::Zip z;
        if (!zip::open(&z, data))
        {
            ui::fail(z.error);
            return 1;
        }
        zip::ZipEntry* e = zip::find(&z, xname);
        if (e == null)
        {
            ui::fail("Entry not found in the archive.");
            return 1;
        }
        char[] buf = zip::extract(&z, e, 512 * 1024 * 1024);
        if (buf.len == 0)
        {
            ui::fail("Failed to extract the entry.");
            return 1;
        }
        if (opath.len == 0)
        {
            ui::fail("Specify an output file with -o <file>.");
            return 1;
        }
        if (!sys::write_file(opath.ptr, buf))
        {
            ui::fail("Failed to write the output file.");
            return 1;
        }
        ui::nl();
        ui::step(sys::cat("Extracted ", sys::fmt_size(buf.len), " -> ", opath));
        return 0;
    }

    if (!json) ui::nl();
    bool ok = analyzer::run(data, path);
    if (!ok)
    {
        if (json)
        {
            report::json();
        }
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

    // ---- class listing mode ----
    if (want_classes)
    {
        String cf = cfilter;
        if (sys::eq(cfilter, "all")) cf = "";
        ui::section("CLASSES");
        uint total = 0;
        for (uint i = 0; i < analyzer::g_ndex; i++)
        {
            total += disasm::list_classes(analyzer::g_raw[i].data, cf, 400);
        }
        if (total == 0) ui::note("No class matched the filter.");
        ui::endcap();
        return 0;
    }

    // ---- disassembly mode ----
    if (want_disasm)
    {
        uint found = 0;
        for (uint i = 0; i < analyzer::g_ndex && found < limit; i++)
        {
            found += disasm::disassemble(analyzer::g_raw[i].data, analyzer::g_dex[i].name, dfilter, limit - found);
        }
        if (found == 0)
        {
            ui::nl();
            ui::fail("No method matched the filter. List classes first with: -c <filter>");
            return 1;
        }
        ui::nl();
        return 0;
    }

    if (want_manifest)
    {
        if (analyzer::g_man_raw.len == 0)
        {
            ui::fail("Manifest is not available to dump.");
        }
        else
        {
            ui::section("ANDROIDMANIFEST.XML  (decoded)");
            axml::Manifest scratch;
            axml::parse(analyzer::g_man_raw, &scratch, true);
            ui::endcap();
        }
    }
    report::full(all_strings);
    ui::nl();
    return 0;
}
