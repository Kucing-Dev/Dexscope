module dexscope::analyzer;
import dexscope::sys;
import dexscope::sha;
import dexscope::ui;
import dexscope::rules;
import dexscope::zip;
import dexscope::axml;
import dexscope::dex;

// ---------------------------------------------------------------------------
//  Orkestrasi analisis: ZIP -> AXML -> DEX -> probe payload -> korelasi perilaku.
// ---------------------------------------------------------------------------

const int S_INFO = 0;
const int S_LOW = 1;
const int S_MED = 2;
const int S_HIGH = 3;
const int S_CRIT = 4;

struct Payload
{
    String name;
    String kind;
    int sev;
    uint size;
}

String g_path;
ulong g_size;
String g_sha;
zip::Zip g_zip;
bool g_zip_ok;
char[] g_man_raw;
axml::Manifest g_man;
dex::DexInfo[16] g_dex;
uint g_ndex;
uint g_nso;
String[8] g_abis;
uint g_nabis;
bool g_sig_v1;
Payload[32] g_payloads;
uint g_npayloads;
uint g_probed;
String[8] g_profiles;
uint g_nprofiles;
bool g_acc;
bool g_admin;
bool g_boot;
bool g_hidden_dex;
bool g_hidden_apk;

// ---- util ---------------------------------------------------------------------

fn bool is_classes_dex(String n)
{
    return !sys::has_char(n, '/') && sys::starts(n, "classes") && sys::ends(n, ".dex");
}

fn bool has_perm(String p)
{
    for (uint i = 0; i < g_man.nperms; i++)
    {
        if (sys::eq(g_man.perms[i], p)) return true;
    }
    return false;
}

fn void profile(int sev, String name, String detail)
{
    rules::add(sev, "Profil", name, detail);
    if (g_nprofiles < 8)
    {
        g_profiles[g_nprofiles] = name;
        g_nprofiles++;
    }
}

fn void add_payload(String name, String kind, int sev, uint size)
{
    if (g_npayloads >= 32) return;
    g_payloads[g_npayloads].name = name;
    g_payloads[g_npayloads].kind = kind;
    g_payloads[g_npayloads].sev = sev;
    g_payloads[g_npayloads].size = size;
    g_npayloads++;
}

// ---- tahap parsing ------------------------------------------------------------

fn void scan_entries()
{
    for (uint i = 0; i < g_zip.count; i++)
    {
        String n = g_zip.entries[i].name;
        if (sys::starts(n, "META-INF/") && (sys::ends(n, ".RSA") || sys::ends(n, ".DSA") || sys::ends(n, ".EC"))) g_sig_v1 = true;
        if (sys::starts(n, "lib/") && sys::ends(n, ".so"))
        {
            g_nso++;
            String rest = sys::strip_prefix(n, "lib/");
            usz e = 0;
            while (e < rest.len && rest[e] != '/') e++;
            String abi = sys::view(rest.ptr, e);
            bool known = false;
            for (uint k = 0; k < g_nabis; k++) if (sys::eq(g_abis[k], abi)) known = true;
            if (!known && g_nabis < 8)
            {
                g_abis[g_nabis] = abi;
                g_nabis++;
            }
        }
    }
}

fn void parse_manifest()
{
    zip::ZipEntry* e = zip::find(&g_zip, "AndroidManifest.xml");
    if (e == null)
    {
        rules::add(S_HIGH, "Manifest", "AndroidManifest.xml tidak ada", "Bukan APK valid, atau entri disembunyikan");
        return;
    }
    g_man_raw = zip::extract(&g_zip, e, 64 * 1024 * 1024);
    if (g_man_raw.len == 0)
    {
        rules::add(S_HIGH, "Manifest", "Manifest tidak dapat diekstrak", "Metode kompresi / header lokal tidak standar (evasi parser)");
        return;
    }
    if (!axml::parse(g_man_raw, &g_man, false))
    {
        rules::add(S_HIGH, "Manifest", "Manifest gagal didekode", "Format AXML rusak atau sengaja dikaburkan");
        return;
    }
    ui::step(sys::cat("AndroidManifest.xml didekode (AXML, ", sys::utoa(g_man.nstrings, true), " string)"));
}

fn void parse_dex_all()
{
    for (uint i = 0; i < g_zip.count && g_ndex < 16; i++)
    {
        zip::ZipEntry* e = &g_zip.entries[i];
        if (!is_classes_dex(e.name)) continue;
        char[] data = zip::extract(&g_zip, e, 256 * 1024 * 1024);
        if (data.len == 0)
        {
            rules::add(S_HIGH, "DEX", e.name, "Gagal diekstrak (kompresi tak standar / terenkripsi / korup)");
            continue;
        }
        if (dex::parse(data, e.name, &g_dex[g_ndex])) { g_ndex++; }
        else { rules::add(S_HIGH, "DEX", e.name, "Magic DEX tidak valid / header rusak"); }
    }
    ulong methods = 0;
    for (uint i = 0; i < g_ndex; i++) methods += g_dex[i].nmethods;
    ui::step(sys::cat(sys::utoa(g_ndex, false), " berkas DEX dianalisis (", sys::utoa(methods, true), " method id, bytecode di-walk)"));
}

fn bool probe_candidate(String n)
{
    if (is_classes_dex(n)) return false;
    if (sys::starts(n, "assets/") || sys::starts(n, "res/raw/")) return true;
    if (sys::ends(n, ".dex") || sys::ends(n, ".jar") || sys::ends(n, ".apk")) return true;
    return false;
}

fn bool is_media_magic(char[] d)
{
    if (d.len < 4) return false;
    if (d[0] == 0x89 && d[1] == 'P') return true;
    if (d[0] == 0xFF && d[1] == 0xD8) return true;
    if (d[0] == 'G' && d[1] == 'I' && d[2] == 'F') return true;
    if (d[0] == 'O' && d[1] == 'g' && d[2] == 'g' && d[3] == 'S') return true;
    if (d[0] == 'R' && d[1] == 'I' && d[2] == 'F' && d[3] == 'F') return true;
    if (d[0] == 'I' && d[1] == 'D' && d[2] == '3') return true;
    if (d[0] == 'w' && d[1] == 'O' && d[2] == 'F') return true;
    if (d[0] == 0x00 && d[1] == 0x01 && d[2] == 0x00 && d[3] == 0x00) return true;
    if (d[0] == 'O' && d[1] == 'T' && d[2] == 'T' && d[3] == 'O') return true;
    if (d[0] == 0x1f && d[1] == 0x8b) return true;
    if (d.len >= 8 && d[4] == 'f' && d[5] == 't' && d[6] == 'y' && d[7] == 'p') return true;
    return false;
}

// Statistik chi-kuadrat distribusi byte (tanpa log). Data acak/terenkripsi ~ 255.
fn double chi_square(char[] d)
{
    usz n = d.len;
    if (n > 65536) n = 65536;
    uint[256] cnt;
    for (usz i = 0; i < n; i++) cnt[d[i]]++;
    double e = (double)n / 256.0;
    double x = 0.0;
    for (uint i = 0; i < 256; i++)
    {
        double df = (double)cnt[i] - e;
        x += df * df / e;
    }
    return x;
}

fn void probe_payloads()
{
    ulong budget = 256 * 1024 * 1024;
    for (uint i = 0; i < g_zip.count; i++)
    {
        zip::ZipEntry* e = &g_zip.entries[i];
        if (!probe_candidate(e.name)) continue;
        if (g_probed >= 400 || e.usize < 64 || e.usize > 32 * 1024 * 1024) continue;
        if (budget < e.usize) break;
        budget -= e.usize;
        char[] d = zip::extract(&g_zip, e, 32 * 1024 * 1024);
        g_probed++;
        if (d.len < 4) continue;
        if (d[0] == 'd' && d[1] == 'e' && d[2] == 'x' && d[3] == '\n')
        {
            g_hidden_dex = true;
            add_payload(e.name, "DEX tersembunyi", S_HIGH, e.usize);
        }
        else if (d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F')
        {
            add_payload(e.name, "ELF native di luar lib/", S_HIGH, e.usize);
        }
        else if (d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4)
        {
            if (sys::ends(e.name, ".apk"))
            {
                g_hidden_apk = true;
                add_payload(e.name, "APK tertanam (dropper)", S_HIGH, e.usize);
            }
            else { add_payload(e.name, "Arsip ZIP/JAR tertanam", S_MED, e.usize); }
        }
        else if (!is_media_magic(d) && d.len >= 4096 && chi_square(d) < 330.0)
        {
            add_payload(e.name, "Blob entropi tinggi (terenkripsi?)", S_MED, e.usize);
        }
    }
    ui::step(sys::cat(sys::utoa(g_probed, false), " entri assets/raw diperiksa (magic + entropi)"));
}

// ---- evaluasi / korelasi --------------------------------------------------------

fn void evaluate_zip()
{
    if (g_zip.dup_names > 0)
    {
        rules::add(S_MED, "Arsip", "Entri ZIP bernama ganda", sys::cat(sys::utoa(g_zip.dup_names, false), " nama duplikat: teknik evasi parser / eksploit 'Master Key'"));
    }
    if (g_zip.odd_methods > 0)
    {
        rules::add(S_MED, "Arsip", "Metode kompresi tidak standar", sys::cat(sys::utoa(g_zip.odd_methods, false), " entri bukan STORED/DEFLATE: bisa membuat tool analisis gagal"));
    }
    if (g_zip.encrypted > 0)
    {
        rules::add(S_HIGH, "Arsip", "Entri ZIP terenkripsi", sys::cat(sys::utoa(g_zip.encrypted, false), " entri memakai flag enkripsi (anti-analisis)"));
    }
    if (g_zip.count != g_zip.declared)
    {
        rules::add(S_LOW, "Arsip", "Jumlah entri central directory tidak konsisten", sys::cat("EOCD menyatakan ", sys::utoa(g_zip.declared, false), ", terbaca ", sys::utoa(g_zip.count, false)));
    }
    if (!g_sig_v1 && !g_zip.sig_block)
    {
        rules::add(S_MED, "Arsip", "APK tidak ditandatangani", "Tidak ada META-INF/*.RSA maupun APK Signing Block");
    }
    for (uint i = 0; i < g_npayloads; i++)
    {
        rules::add(g_payloads[i].sev, "Payload", g_payloads[i].kind, g_payloads[i].name);
    }
}

fn void evaluate_components()
{
    uint exported_open = 0;
    for (uint i = 0; i < g_man.ncomps; i++)
    {
        axml::Component* c = &g_man.comps[i];
        String p = c.permission;
        if (sys::eq(p, "android.permission.BIND_ACCESSIBILITY_SERVICE"))
        {
            g_acc = true;
            rules::add(S_HIGH, "Komponen", "AccessibilityService terdaftar", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_DEVICE_ADMIN"))
        {
            g_admin = true;
            rules::add(S_HIGH, "Komponen", "Device Admin receiver terdaftar", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"))
        {
            rules::add(S_HIGH, "Komponen", "NotificationListener terdaftar (baca semua notifikasi)", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_INPUT_METHOD"))
        {
            rules::add(S_MED, "Komponen", "Input Method (IME) kustom (potensi keylogger)", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_VPN_SERVICE"))
        {
            rules::add(S_MED, "Komponen", "VpnService terdaftar (intersepsi lalu lintas)", c.name);
        }

        for (uint a = 0; a < c.nactions; a++)
        {
            String act = c.actions[a];
            if (sys::eq(act, "android.provider.Telephony.SMS_RECEIVED"))
            {
                rules::add(S_HIGH, "Komponen", "Receiver SMS_RECEIVED", c.name);
                if (c.prio >= 999) rules::add(S_MED, "Komponen", "Prioritas intent-filter SMS sangat tinggi", sys::cat(c.name, "  (priority ", sys::utoa(c.prio, false), ")"));
            }
            else if (sys::eq(act, "android.intent.action.BOOT_COMPLETED") || sys::eq(act, "android.intent.action.QUICKBOOT_POWERON"))
            {
                g_boot = true;
                rules::add(S_LOW, "Komponen", "Auto-start saat boot (persistence)", c.name);
            }
            else if (sys::eq(act, "android.app.action.DEVICE_ADMIN_ENABLED"))
            {
                g_admin = true;
            }
            else if (sys::eq(act, "android.intent.action.NEW_OUTGOING_CALL"))
            {
                rules::add(S_MED, "Komponen", "Memantau panggilan keluar", c.name);
            }
        }
        if (sys::eq(c.exported, "true") && p.len == 0 && !c.launcher) exported_open++;
    }
    if (exported_open > 0)
    {
        rules::add(S_INFO, "Manifest", "Komponen exported tanpa permission", sys::cat(sys::utoa(exported_open, false), " komponen dapat dipanggil aplikasi lain"));
    }
}

fn void evaluate_manifest()
{
    if (!g_man.ok) return;
    uint serious = 0;
    for (uint i = 0; i < g_man.nperms; i++)
    {
        for (uint r = 0; r < rules::PERM_RULES.len; r++)
        {
            if (sys::eq(g_man.perms[i], rules::PERM_RULES[r].name))
            {
                rules::add(rules::PERM_RULES[r].sev, "Izin", g_man.perms[i], rules::PERM_RULES[r].why);
                if (rules::PERM_RULES[r].sev >= S_MED) serious++;
                break;
            }
        }
    }
    uint tsdk = sys::atou(g_man.target_sdk);
    if (tsdk > 0 && tsdk < 23 && serious >= 3)
    {
        rules::add(S_MED, "Manifest", "targetSdkVersion lama (< 23)", sys::cat("target ", g_man.target_sdk, ": izin runtime dilewati, semua izin langsung diberikan saat instal"));
    }
    if (sys::eq(g_man.debuggable, "true")) rules::add(S_MED, "Manifest", "Aplikasi debuggable", "android:debuggable=true pada build rilis");
    if (sys::eq(g_man.allow_backup, "true")) rules::add(S_LOW, "Manifest", "allowBackup aktif", "Data aplikasi dapat diekstrak lewat adb backup");
    if (sys::eq(g_man.cleartext, "true")) rules::add(S_LOW, "Manifest", "Cleartext traffic diizinkan", "usesCleartextTraffic=true");
    if (!g_man.has_launcher && g_man.ncomps > 0 && g_man.nperms > 0)
    {
        rules::add(S_MED, "Manifest", "Tidak ada activity LAUNCHER", "Aplikasi tanpa ikon: pola khas stub / dropper / stalkerware");
    }
    if (g_man.anomalies > 0)
    {
        rules::add(S_MED, "Manifest", "Manifest malformed / dikaburkan", sys::cat(sys::utoa(g_man.anomalies, false), " anomali (indeks string / ukuran chunk tidak valid)"));
    }
    if (g_man.obf_attrs > 0)
    {
        rules::add(S_MED, "Manifest", "Nama atribut dikaburkan", sys::cat(sys::utoa(g_man.obf_attrs, false), " atribut dipulihkan via tabel resource-ID"));
    }
    evaluate_components();
}

fn void evaluate_dex()
{
    uint classes = 0;
    uint shortn = 0;
    uint native = 0;
    for (uint i = 0; i < g_ndex; i++)
    {
        dex::DexInfo* d = &g_dex[i];
        if (!d.adler_ok) rules::add(S_MED, "DEX", d.name, "Checksum Adler32 header tidak cocok: berkas dipatch setelah build atau dipak");
        if (!d.size_ok) rules::add(S_LOW, "DEX", d.name, "file_size di header berbeda dari ukuran sebenarnya (data tambahan / terpotong)");
        classes += d.nclasses;
        shortn += d.short_names;
        native += d.native_methods;
    }
    if (classes >= 50)
    {
        uint pct = shortn * 100 / classes;
        if (pct >= 60) rules::add(S_LOW, "DEX", "Identifier dikaburkan", sys::cat(sys::utoa(pct, false), "% nama kelas pendek (ProGuard/R8 atau obfuscator kustom)"));
    }
    if (native > 0) rules::add(S_INFO, "DEX", "Metode native (JNI)", sys::cat(sys::utoa(native, false), " metode native di bytecode"));
}

fn void evaluate_apis()
{
    for (uint r = 0; r < rules::API_RULES.len; r++)
    {
        uint n = rules::g_hits[r].count;
        if (n == 0) continue;
        rules::ApiRule ar = rules::API_RULES[r];
        String title = sys::cat(sys::simple_class(ar.cls), ".", ar.name, "()");
        String detail = sys::cat(ar.why, "  [", sys::utoa(n, true), " pemanggilan]");
        rules::add(ar.sev, ar.cat, title, detail);
    }
}

fn void evaluate_profiles()
{
    bool sms_in = has_perm("android.permission.RECEIVE_SMS") || has_perm("android.permission.READ_SMS");
    bool sms_out = has_perm("android.permission.SEND_SMS") || rules::api_count("Landroid/telephony/SmsManager;", "sendTextMessage") > 0;
    bool aborted = rules::api_count("Landroid/content/BroadcastReceiver;", "abortBroadcast") > 0;
    bool loader = rules::api_count("Ldalvik/system/DexClassLoader;", "<init>") > 0 || rules::api_count("Ldalvik/system/InMemoryDexClassLoader;", "<init>") > 0;
    bool installer = has_perm("android.permission.REQUEST_INSTALL_PACKAGES") || rules::api_count("Landroid/content/pm/PackageInstaller;", "createSession") > 0;
    bool locker = rules::api_count("Landroid/app/admin/DevicePolicyManager;", "lockNow") > 0
        || rules::api_count("Landroid/app/admin/DevicePolicyManager;", "resetPassword") > 0
        || rules::api_count("Landroid/app/admin/DevicePolicyManager;", "wipeData") > 0;
    uint classes = 0;
    for (uint i = 0; i < g_ndex; i++) classes += g_dex[i].nclasses;

    if (sms_in && (sms_out || aborted))
    {
        profile(S_HIGH, "SMS stealer / premium-SMS", "Izin & API SMS dikombinasikan: baca/cegat SMS masuk + kirim/blokir SMS");
    }
    if (has_perm("android.permission.SYSTEM_ALERT_WINDOW") && g_acc)
    {
        profile(S_CRIT, "Banking trojan (overlay + accessibility)", "SYSTEM_ALERT_WINDOW + AccessibilityService: pola klasik overlay attack & auto-grant");
    }
    if ((installer && (loader || g_hidden_apk)) || (loader && g_hidden_dex))
    {
        profile(S_HIGH, "Dropper / loader payload", "Memuat/memasang kode tambahan (DexClassLoader / APK / DEX tersembunyi)");
    }
    if (g_admin && locker)
    {
        profile(S_HIGH, "Locker / ransomware-like", "Device Admin + API lock/wipe: mampu mengunci atau menghapus perangkat");
    }
    if (has_perm("android.permission.RECORD_AUDIO") && (has_perm("android.permission.READ_CONTACTS") || has_perm("android.permission.ACCESS_FINE_LOCATION")) && g_boot)
    {
        profile(S_MED, "Spyware / stalkerware", "Rekam audio + kontak/lokasi + auto-start saat boot");
    }
    if (g_ndex > 0 && classes < 40 && (loader || g_hidden_dex || g_hidden_apk))
    {
        profile(S_HIGH, "Packer stub", "DEX utama sangat kecil dan memuat payload lain saat runtime");
    }
}

fn void evaluate()
{
    evaluate_zip();
    evaluate_manifest();
    evaluate_dex();
    evaluate_apis();
    evaluate_profiles();
}

// ---- entry point analisis ----------------------------------------------------

fn bool run(char[] data, String path)
{
    g_path = path;
    g_size = data.len;
    ui::step(sys::cat("Berkas dimuat (", sys::fmt_size(data.len), ")"));
    g_sha = sha::sha256_hex(data);
    ui::step("SHA-256 dihitung");
    if (!zip::open(&g_zip, data))
    {
        rules::add(S_HIGH, "Arsip", "Bukan ZIP/APK yang valid", g_zip.error);
        return false;
    }
    g_zip_ok = true;
    ui::step(sys::cat("Central directory ZIP dibaca (", sys::utoa(g_zip.count, true), " entri)"));
    scan_entries();
    parse_manifest();
    parse_dex_all();
    probe_payloads();
    evaluate();
    ui::step("Heuristik & korelasi perilaku dievaluasi");
    return true;
}
