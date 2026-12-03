module dexscope::ui;
import std::io;
import dexscope::sys;

// ---------------------------------------------------------------------------
//  Toolkit CLI modern: truecolor, gradient, kartu berbingkai, badge severity,
//  gauge risiko, tabel berkolom. Semua teks dari sampel disanitasi (sys::clean)
//  so they cannot inject escape sequences into the analyst terminal.
// ---------------------------------------------------------------------------

const usz WIDTH = 90;

const int C_TEXT = 0;
const int C_DIM = 1;
const int C_ACCENT = 2;
const int C_GOOD = 3;
const int C_WARN = 4;
const int C_BAD = 5;
const int C_CRIT = 6;
const int C_INFO = 7;
const int C_VIOLET = 8;

bool g_color = true;
bool g_quiet = false;

fn void reset()
{
    if (g_color) io::print("\e[0m");
}

fn void bold()
{
    if (g_color) io::print("\e[1m");
}

fn void nl()
{
    io::print("\n");
}

fn void rgb(uint r, uint g, uint b)
{
    if (g_color) io::printf("\e[38;2;%d;%d;%dm", r, g, b);
}

fn void col(int c)
{
    if (!g_color) return;
    if (c == C_DIM) { rgb(110, 118, 135); }
    else if (c == C_ACCENT) { rgb(0, 214, 255); }
    else if (c == C_GOOD) { rgb(80, 250, 140); }
    else if (c == C_WARN) { rgb(255, 196, 70); }
    else if (c == C_BAD) { rgb(255, 110, 100); }
    else if (c == C_CRIT) { rgb(255, 70, 160); }
    else if (c == C_INFO) { rgb(110, 160, 255); }
    else if (c == C_VIOLET) { rgb(176, 120, 255); }
    else { rgb(222, 228, 238); }
}

fn void put(int c, String s)
{
    col(c);
    io::print(s);
    reset();
}

fn void repeat(String s, usz n)
{
    for (usz i = 0; i < n; i++) io::print(s);
}

// ---- severity -----------------------------------------------------------------

fn int sev_col(int sev)
{
    if (sev >= 4) return C_CRIT;
    if (sev == 3) return C_BAD;
    if (sev == 2) return C_WARN;
    if (sev == 1) return C_ACCENT;
    return C_INFO;
}

fn String sev_label(int sev)
{
    if (sev >= 4) return "CRIT";
    if (sev == 3) return "HIGH";
    if (sev == 2) return "MED ";
    if (sev == 1) return "LOW ";
    return "INFO";
}

fn void badge(int sev)
{
    String label = sev_label(sev);
    if (!g_color)
    {
        io::print("[");
        io::print(label);
        io::print("]");
        return;
    }
    uint r = 90;
    uint g = 150;
    uint b = 255;
    if (sev >= 4) { r = 255; g = 70; b = 160; }
    else if (sev == 3) { r = 255; g = 110; b = 100; }
    else if (sev == 2) { r = 255; g = 196; b = 70; }
    else if (sev == 1) { r = 0; g = 200; b = 230; }
    io::printf("\e[48;2;%d;%d;%dm\e[38;2;14;16;24m\e[1m %s \e[0m", r, g, b, label);
}

fn void gauge(uint score, uint width)
{
    uint filled = score * width / 100;
    if (filled > width) filled = width;
    int c = C_GOOD;
    if (score >= 70) { c = C_CRIT; }
    else if (score >= 45) { c = C_BAD; }
    else if (score >= 20) { c = C_WARN; }
    col(c);
    repeat("█", (usz)filled);
    reset();
    col(C_DIM);
    repeat("░", (usz)(width - filled));
    reset();
}

// ---- gradient teks (per codepoint) ------------------------------------------------

fn void grad(String s, uint r1, uint g1, uint b1, uint r2, uint g2, uint b2)
{
    usz n = sys::vis_len(s);
    usz i = 0;
    usz idx = 0;
    while (i < s.len)
    {
        usz l = sys::cp_len(s, i);
        uint t = 0;
        if (n > 1) t = (uint)(idx * 1000 / (n - 1));
        rgb((r1 * (1000 - t) + r2 * t) / 1000, (g1 * (1000 - t) + g2 * t) / 1000, (b1 * (1000 - t) + b2 * t) / 1000);
        io::print(sys::view(s.ptr + i, l));
        i += l;
        idx++;
    }
    reset();
}

fn void banner()
{
    nl();
    io::print("  ");
    grad("█▀▄ █▀▀ ▀▄▀ █▀ █▀▀ █▀█ █▀█ █▀▀", 0, 229, 255, 176, 102, 255);
    nl();
    io::print("  ");
    grad("█▄▀ ██▄ █ █ ▄█ █▄▄ █▄█ █▀▀ ██▄", 0, 229, 255, 176, 102, 255);
    nl();
    nl();
    io::print("  ");
    put(C_TEXT, "Android DEX Bytecode & Manifest Inspector");
    put(C_DIM, "  ·  v2.0.0  ·  pure C3, zero JVM");
    nl();
    io::print("  ");
    put(C_DIM, "static analysis only — the sample is never executed");
    nl();
}

fn void step(String msg)
{
    if (g_quiet) return;
    io::print("  ");
    put(C_GOOD, "✔ ");
    put(C_DIM, msg);
    nl();
}

fn void fail(String msg)
{
    io::print("  ");
    put(C_CRIT, "✘ ");
    put(C_TEXT, msg);
    nl();
}

// ---- kartu / bagian --------------------------------------------------------------

fn void bar()
{
    col(C_DIM);
    io::print("│  ");
    reset();
}

fn void gap()
{
    col(C_DIM);
    io::print("│");
    reset();
    nl();
}

fn void section(String title)
{
    nl();
    col(C_ACCENT);
    io::print("╭─");
    reset();
    put(C_VIOLET, "◆ ");
    bold();
    col(C_TEXT);
    io::print(title);
    reset();
    io::print(" ");
    col(C_DIM);
    usz used = 5 + sys::vis_len(title);
    if (WIDTH > used) repeat("─", WIDTH - used);
    reset();
    nl();
}

fn void sub(String title)
{
    gap();
    bar();
    bold();
    col(C_VIOLET);
    io::print(title);
    reset();
    nl();
}

fn void endcap()
{
    col(C_DIM);
    io::print("╰");
    repeat("─", WIDTH - 1);
    reset();
    nl();
}

fn void cell(int color, String s, usz w)
{
    String t = sys::clean(s, w);
    put(color, t);
    usz v = sys::vis_len(t);
    for (usz i = v; i < w; i++) io::print(" ");
}

fn void cellr(int color, String s, usz w)
{
    String t = sys::clean(s, w);
    usz v = sys::vis_len(t);
    for (usz i = v; i < w; i++) io::print(" ");
    put(color, t);
}

fn void kvc(String key, int color, String val)
{
    bar();
    cell(C_DIM, key, 13);
    put(color, sys::clean(val, WIDTH - 18));
    nl();
}

fn void kv(String key, String val)
{
    kvc(key, C_TEXT, val);
}

fn void note(String s)
{
    bar();
    put(C_DIM, sys::clean(s, WIDTH - 5));
    nl();
}

// ---- dump XML berwarna ------------------------------------------------------------

fn void xml_open(uint depth, String name, String* an, String* av, bool* ans, uint n)
{
    bar();
    for (uint i = 0; i < depth; i++) io::print("  ");
    put(C_DIM, "<");
    put(C_ACCENT, sys::clean(name, 60));
    for (uint i = 0; i < n; i++)
    {
        io::print(" ");
        if (ans[i]) put(C_VIOLET, "android:");
        put(C_VIOLET, sys::clean(an[i], 40));
        put(C_DIM, "=\"");
        put(C_TEXT, sys::clean(av[i], 64));
        put(C_DIM, "\"");
    }
    put(C_DIM, ">");
    nl();
}

fn void xml_close(uint depth, String name)
{
    bar();
    for (uint i = 0; i < depth; i++) io::print("  ");
    put(C_DIM, "</");
    put(C_ACCENT, sys::clean(name, 60));
    put(C_DIM, ">");
    nl();
}
