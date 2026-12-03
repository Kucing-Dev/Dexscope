module dexscope::analyzer;
import dexscope::sys;
import dexscope::sha;
import dexscope::ui;
import dexscope::rules;
import dexscope::zip;
import dexscope::axml;
import dexscope::dex;
import dexscope::decode;

// ---------------------------------------------------------------------------
//  Analysis orchestration: (XAPK/APKS unwrap) -> ZIP -> AXML -> DEX -> payload probe
//  -> behaviour correlation.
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

struct BufRef
{
    char* p;
}

struct Raw
{
    char[] data;
}

String g_path;
ulong g_size;
String g_sha;
String g_inner_sha;
zip::Zip g_zip;
bool g_zip_ok;
char[] g_man_raw;
axml::Manifest g_man;
dex::DexInfo[16] g_dex;
Raw[16] g_raw;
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
bool g_notif;
bool g_elf;
bool g_hidden_dex;
bool g_hidden_apk;
int g_profile_max = -1;
String g_profile_top;
bool g_bundle;
String g_inner_name;
String[6] g_bundle_list;
uint g_nbundle;
uint g_bundle_total;
BufRef[128] g_bufs;
uint g_nbufs;

// ---- memory management / state reset (used by batch mode) -------------------------

fn char[] fetch(zip::Zip* z, zip::ZipEntry* e, usz limit)
{
    char[] b = zip::extract(z, e, limit);
    if (b.len > 0 && e.method == 8 && g_nbufs < 128)
    {
        g_bufs[g_nbufs].p = b.ptr;
        g_nbufs++;
    }
    return b;
}

fn void release()
{
    for (uint i = 0; i < g_nbufs; i++) sys::c_free(g_bufs[i].p);
    g_nbufs = 0;
}

fn void reset()
{
    zip::Zip bz;
    g_zip = bz;
    axml::Manifest bm;
    g_man = bm;
    dex::DexInfo bd;
    Raw braw;
    for (uint i = 0; i < 16; i++)
    {
        g_dex[i] = bd;
        g_raw[i] = braw;
    }
    rules::ApiHit bh;
    for (uint i = 0; i < 64; i++) rules::g_hits[i] = bh;
    char[] none;
    g_man_raw = none;
    g_ndex = 0;
    g_nso = 0;
    g_nabis = 0;
    g_sig_v1 = false;
    g_npayloads = 0;
    g_probed = 0;
    g_nprofiles = 0;
    g_acc = false;
    g_admin = false;
    g_boot = false;
    g_notif = false;
    g_elf = false;
    g_hidden_dex = false;
    g_hidden_apk = false;
    g_profile_max = -1;
    g_profile_top = "";
    g_bundle = false;
    g_inner_name = "";
    g_inner_sha = "";
    g_nbundle = 0;
    g_bundle_total = 0;
    g_zip_ok = false;
    rules::g_nfind = 0;
    rules::g_nioc = 0;
    rules::g_ioc_total = 0;
    rules::g_url_total = 0;
    rules::g_floor = 0;
}

// ---- util -----------------------------------------------------------------------------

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

fn uint ioc_kind_count(String prefix)
{
    uint n = 0;
    for (uint i = 0; i < rules::g_nioc; i++)
    {
        if (sys::starts(rules::g_iocs[i].kind, prefix)) n++;
    }
    return n;
}

fn void profile(int sev, String name, String detail)
{
    rules::add(sev, "Profile", name, detail);
    if (sev > g_profile_max)
    {
        g_profile_max = sev;
        g_profile_top = name;
    }
    if (sev >= 4 && rules::g_floor < 70) rules::g_floor = 70;
    if (sev == 3 && rules::g_floor < 45) rules::g_floor = 45;
    if (sev == 2 && rules::g_floor < 20) rules::g_floor = 20;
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

fn void note_payload_kind(String kind)
{
    if (sys::eq(kind, "DEX")) g_hidden_dex = true;
    if (sys::eq(kind, "ELF")) g_elf = true;
    if (sys::eq(kind, "ZIP/APK")) g_hidden_apk = true;
}

// ---- XAPK / APKS bundle handling -------------------------------------------------------

fn zip::ZipEntry* pick_inner_apk(zip::Zip* z)
{
    zip::ZipEntry* best = null;
    zip::ZipEntry* pref = null;
    for (uint i = 0; i < z.count; i++)
    {
        zip::ZipEntry* e = &z.entries[i];
        if (!sys::ends(e.name, ".apk")) continue;
        g_bundle_total++;
        if (g_nbundle < 6)
        {
            g_bundle_list[g_nbundle] = e.name;
            g_nbundle++;
        }
        String base = sys::after_last(e.name, '/');
        if (sys::eq(base, "base.apk") || sys::eq(base, "base-master.apk")) pref = e;
        if (sys::starts(base, "split_config.") || sys::starts(base, "config.")) continue;
        if (best == null || e.usize > best.usize) best = e;
    }
    if (pref != null) return pref;
    return best;
}

// ---- parsing stages ----------------------------------------------------------------------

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
        rules::add(S_HIGH, "Manifest", "AndroidManifest.xml is missing", "Not a valid APK, or the entry is hidden");
        return;
    }
    g_man_raw = fetch(&g_zip, e, 64 * 1024 * 1024);
    if (g_man_raw.len == 0)
    {
        rules::add(S_HIGH, "Manifest", "Manifest could not be extracted", "Non-standard compression method / local header (parser evasion)");
        return;
    }
    if (!axml::parse(g_man_raw, &g_man, false))
    {
        rules::add(S_HIGH, "Manifest", "Manifest failed to decode", "Corrupt AXML or deliberately obfuscated");
        return;
    }
    ui::step(sys::cat("AndroidManifest.xml decoded (AXML, ", sys::utoa(g_man.nstrings, true), " strings)"));
}

fn void parse_dex_all()
{
    for (uint i = 0; i < g_zip.count && g_ndex < 16; i++)
    {
        zip::ZipEntry* e = &g_zip.entries[i];
        if (!is_classes_dex(e.name)) continue;
        char[] data = fetch(&g_zip, e, 256 * 1024 * 1024);
        if (data.len == 0)
        {
            rules::add(S_HIGH, "DEX", e.name, "Extraction failed (non-standard compression / encrypted / corrupt)");
            continue;
        }
        if (dex::parse(data, e.name, &g_dex[g_ndex]))
        {
            g_raw[g_ndex].data = data;
            g_ndex++;
        }
        else
        {
            rules::add(S_HIGH, "DEX", e.name, "Invalid DEX magic / corrupt header");
        }
    }
    ulong methods = 0;
    for (uint i = 0; i < g_ndex; i++) methods += g_dex[i].nmethods;
    ui::step(sys::cat(sys::utoa(g_ndex, false), " DEX file(s) analyzed (", sys::utoa(methods, true), " method ids, bytecode walked)"));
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

// Chi-square statistic of the byte distribution (no logs needed). Random data ~ 255.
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

fn void inspect_blob(zip::ZipEntry* e, char[] d)
{
    if (d[0] == 'd' && d[1] == 'e' && d[2] == 'x' && d[3] == '\n')
    {
        g_hidden_dex = true;
        add_payload(e.name, "Hidden DEX", S_HIGH, e.usize);
    }
    else if (d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F')
    {
        g_elf = true;
        add_payload(e.name, "Native ELF outside lib/", S_HIGH, e.usize);
    }
    else if (d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4)
    {
        if (sys::ends(e.name, ".apk"))
        {
            g_hidden_apk = true;
            add_payload(e.name, "Embedded APK (dropper)", S_HIGH, e.usize);
        }
        else
        {
            add_payload(e.name, "Embedded ZIP/JAR archive", S_MED, e.usize);
        }
    }
    else
    {
        String b64 = decode::b64_blob_kind(d);
        if (b64.len > 0)
        {
            note_payload_kind(b64);
            add_payload(e.name, sys::cat("Base64-encoded ", b64, " payload"), S_HIGH, e.usize);
        }
        else
        {
            String xk = "";
            uint key = decode::xor_magic(d, &xk);
            if (key != 0)
            {
                note_payload_kind(xk);
                add_payload(e.name, sys::cat("XOR-obfuscated ", xk, " payload (key 0x", sys::htoa(key, 2), ")"), S_HIGH, e.usize);
            }
            else if (!is_media_magic(d) && d.len >= 4096 && chi_square(d) < 330.0)
            {
                add_payload(e.name, "High-entropy blob (encrypted?)", S_MED, e.usize);
            }
        }
    }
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
        if (d.len >= 4) inspect_blob(e, d);
        if (d.len > 0 && e.method == 8) sys::c_free(d.ptr);
    }
    ui::step(sys::cat(sys::utoa(g_probed, false), " assets/raw entries probed (magic, Base64, XOR, entropy)"));
}

// ---- evaluation / correlation -----------------------------------------------------------

fn void evaluate_zip()
{
    if (g_bundle)
    {
        rules::add(S_INFO, "Archive", "Split bundle (XAPK / APKS) unwrapped", sys::cat("Analyzing ", g_inner_name, " (", sys::utoa(g_bundle_total, false), " APKs in bundle)"));
    }
    if (g_zip.dup_names > 0)
    {
        rules::add(S_MED, "Archive", "Duplicate ZIP entry names", sys::cat(sys::utoa(g_zip.dup_names, false), " duplicate names: parser-evasion technique / 'Master Key' exploit"));
    }
    if (g_zip.odd_methods > 0)
    {
        rules::add(S_MED, "Archive", "Non-standard compression method", sys::cat(sys::utoa(g_zip.odd_methods, false), " entries are neither STORED nor DEFLATE: can break analysis tools"));
    }
    if (g_zip.encrypted > 0)
    {
        rules::add(S_HIGH, "Archive", "Encrypted ZIP entries", sys::cat(sys::utoa(g_zip.encrypted, false), " entries use the encryption flag (anti-analysis)"));
    }
    if (g_zip.count != g_zip.declared)
    {
        rules::add(S_LOW, "Archive", "Inconsistent central directory entry count", sys::cat("EOCD declares ", sys::utoa(g_zip.declared, false), ", parsed ", sys::utoa(g_zip.count, false)));
    }
    if (!g_sig_v1 && !g_zip.sig_block)
    {
        rules::add(S_MED, "Archive", "APK is not signed", "No META-INF/*.RSA and no APK Signing Block");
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
            rules::add(S_HIGH, "Component", "AccessibilityService registered", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_DEVICE_ADMIN"))
        {
            g_admin = true;
            rules::add(S_HIGH, "Component", "Device Admin receiver registered", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"))
        {
            g_notif = true;
            rules::add(S_HIGH, "Component", "NotificationListener registered (reads all notifications)", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_INPUT_METHOD"))
        {
            rules::add(S_MED, "Component", "Custom Input Method (IME): potential keylogger", c.name);
        }
        else if (sys::eq(p, "android.permission.BIND_VPN_SERVICE"))
        {
            rules::add(S_MED, "Component", "VpnService registered (traffic interception)", c.name);
        }

        bool boot_flagged = false;
        for (uint a = 0; a < c.nactions; a++)
        {
            String act = c.actions[a];
            if (sys::eq(act, "android.provider.Telephony.SMS_RECEIVED"))
            {
                rules::add(S_HIGH, "Component", "SMS_RECEIVED receiver", c.name);
                if (c.prio >= 999)
                {
                    rules::add(S_MED, "Component", "Very high SMS intent-filter priority", sys::cat(c.name, "  (priority ", sys::utoa(c.prio, false), ")"));
                }
            }
            else if (sys::eq(act, "android.intent.action.BOOT_COMPLETED") || sys::eq(act, "android.intent.action.QUICKBOOT_POWERON"))
            {
                g_boot = true;
                if (!boot_flagged)
                {
                    rules::add(S_LOW, "Component", "Auto-start on boot (persistence)", c.name);
                    boot_flagged = true;
                }
            }
            else if (sys::eq(act, "android.app.action.DEVICE_ADMIN_ENABLED"))
            {
                g_admin = true;
            }
            else if (sys::eq(act, "android.intent.action.NEW_OUTGOING_CALL"))
            {
                rules::add(S_MED, "Component", "Outgoing-call monitoring", c.name);
            }
        }
        if (sys::eq(c.exported, "true") && p.len == 0 && !c.launcher) exported_open++;
    }
    if (exported_open > 0)
    {
        rules::add(S_INFO, "Manifest", "Exported components without permission", sys::cat(sys::utoa(exported_open, false), " components callable by other apps"));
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
                rules::add(rules::PERM_RULES[r].sev, "Permission", g_man.perms[i], rules::PERM_RULES[r].why);
                if (rules::PERM_RULES[r].sev >= S_MED) serious++;
                break;
            }
        }
    }
    uint tsdk = sys::atou(g_man.target_sdk);
    if (tsdk > 0 && tsdk < 23 && serious >= 3)
    {
        rules::add(S_MED, "Manifest", "Legacy targetSdkVersion (< 23)", sys::cat("target ", g_man.target_sdk, ": runtime permissions bypassed, everything is granted at install"));
    }
    if (sys::eq(g_man.debuggable, "true")) rules::add(S_MED, "Manifest", "Debuggable application", "android:debuggable=true in a release build");
    if (sys::eq(g_man.allow_backup, "true")) rules::add(S_LOW, "Manifest", "allowBackup enabled", "App data can be extracted via adb backup");
    if (sys::eq(g_man.cleartext, "true")) rules::add(S_LOW, "Manifest", "Cleartext traffic allowed", "usesCleartextTraffic=true");
    if (!g_man.has_launcher && g_man.ncomps > 0 && g_man.nperms > 0)
    {
        rules::add(S_MED, "Manifest", "No LAUNCHER activity", "App has no icon: typical of stubs, droppers and stalkerware");
    }
    if (g_man.anomalies > 0)
    {
        rules::add(S_MED, "Manifest", "Malformed / obfuscated manifest", sys::cat(sys::utoa(g_man.anomalies, false), " anomalies (invalid string indices / chunk sizes)"));
    }
    if (g_man.obf_attrs > 0)
    {
        rules::add(S_MED, "Manifest", "Obfuscated attribute names", sys::cat(sys::utoa(g_man.obf_attrs, false), " attributes recovered via the resource-ID table"));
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
        if (!d.adler_ok) rules::add(S_MED, "DEX", d.name, "Header Adler32 mismatch: file patched after build or packed");
        if (!d.size_ok) rules::add(S_LOW, "DEX", d.name, "Header file_size differs from the real size (trailing data / truncated)");
        classes += d.nclasses;
        shortn += d.short_names;
        native += d.native_methods;
    }
    if (classes >= 50)
    {
        uint pct = shortn * 100 / classes;
        if (pct >= 60) rules::add(S_LOW, "DEX", "Obfuscated identifiers", sys::cat(sys::utoa(pct, false), "% of class names are short (ProGuard/R8 or custom obfuscator)"));
    }
    if (native > 0) rules::add(S_INFO, "DEX", "Native (JNI) methods", sys::cat(sys::utoa(native, false), " native methods in bytecode"));

    uint decoded = ioc_kind_count("Decoded");
    uint payloads = ioc_kind_count("Payload:");
    if (decoded > 0)
    {
        rules::add(S_MED, "Obfuscation", "Encoded strings decoded", sys::cat(sys::utoa(decoded, false), " pool strings were Base64 / hex / XOR encoded (see IOCs)"));
    }
    if (payloads > 0)
    {
        g_hidden_dex = true;
        rules::add(S_HIGH, "Obfuscation", "Payload hidden in an encoded string", sys::cat(sys::utoa(payloads, false), " strings decode to DEX / ELF / ZIP content"));
    }
}

fn void evaluate_apis()
{
    for (uint r = 0; r < rules::API_RULES.len; r++)
    {
        uint n = rules::g_hits[r].count;
        if (n == 0) continue;
        rules::ApiRule ar = rules::API_RULES[r];
        String title = sys::cat(sys::simple_class(ar.cls), ".", ar.name, "()");
        String detail = sys::cat(ar.why, "  [", sys::utoa(n, true), " calls]");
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
        profile(S_HIGH, "SMS stealer / premium-SMS", "SMS permissions and APIs combined: read/intercept incoming SMS + send/abort SMS");
    }
    if (has_perm("android.permission.SYSTEM_ALERT_WINDOW") && g_acc)
    {
        profile(S_CRIT, "Banking trojan (overlay + accessibility)", "SYSTEM_ALERT_WINDOW + AccessibilityService: classic overlay attack and auto-grant pattern");
    }
    if ((installer && (loader || g_hidden_apk)) || (loader && g_hidden_dex))
    {
        profile(S_HIGH, "Dropper / payload loader", "Loads or installs extra code (DexClassLoader / embedded APK / hidden DEX)");
    }
    if (g_admin && locker)
    {
        profile(S_HIGH, "Locker / ransomware-like", "Device Admin + lock/wipe APIs: can lock or erase the device");
    }
    if (has_perm("android.permission.RECORD_AUDIO") && (has_perm("android.permission.READ_CONTACTS") || has_perm("android.permission.ACCESS_FINE_LOCATION")) && g_boot)
    {
        profile(S_MED, "Spyware / stalkerware", "Audio recording + contacts/location + auto-start on boot");
    }
    if (g_ndex > 0 && classes < 40 && (loader || g_hidden_dex || g_hidden_apk))
    {
        profile(S_HIGH, "Packer stub", "Tiny main DEX that loads another payload at runtime");
    }

    uint bots = ioc_kind_count("Botnet:");
    uint miners = ioc_kind_count("Cryptominer:");
    uint ransom = ioc_kind_count("Ransom note") + ioc_kind_count("Ransom keyword");
    uint rootstr = ioc_kind_count("Root:");
    uint exfil = ioc_kind_count("Exfil/C2:");
    uint udp = rules::api_count("Ljava/net/DatagramSocket;", "send");
    uint socks = rules::api_count("Ljava/net/Socket;", "<init>");
    uint shell = rules::api_count("Ljava/lang/Runtime;", "exec") + rules::api_count("Ljava/lang/ProcessBuilder;", "start");
    uint cipher = rules::api_count("Ljavax/crypto/Cipher;", "getInstance");
    bool netraw = udp > 0 || socks > 0;

    if (g_acc && g_admin && (g_notif || g_boot))
    {
        profile(S_CRIT, "Accessibility-based spyware / RAT", "Accessibility + Device Admin + notifications/boot: screen control, OTP theft, hard to remove");
    }
    if (g_acc && sms_in)
    {
        profile(S_CRIT, "Banker / OTP stealer via Accessibility", "Accessibility + SMS read permission: grabs OTPs and drives banking apps");
    }
    if (bots > 0)
    {
        if (netraw || g_elf || shell > 0)
        {
            profile(S_CRIT, "IoT botnet (Mirai-like)", "Botnet strings (default credentials / DDoS) + raw networking, ELF, or shell execution");
        }
        else
        {
            profile(S_HIGH, "Possible botnet", "Botnet-style strings found, but no raw-network activity evidence");
        }
    }
    else if (g_elf && netraw && shell > 0)
    {
        profile(S_HIGH, "Botnet / native loader", "ELF payload + raw sockets + shell execution");
    }
    if (miners > 0)
    {
        profile(S_HIGH, "Cryptominer / cryptojacker", "Mining pool / stratum strings found");
    }
    if (ransom > 0)
    {
        if (cipher > 0 || g_admin || has_perm("android.permission.MANAGE_EXTERNAL_STORAGE"))
        {
            profile(S_CRIT, "Ransomware / crypto-locker", "Ransom text + encryption / device admin / full storage access");
        }
        else
        {
            profile(S_HIGH, "Possible ransomware", "Ransom text found without clear encryption components");
        }
    }
    if (rules::api_count("Landroid/content/ClipboardManager;", "setPrimaryClip") > 0 && rules::api_count("Landroid/content/ClipboardManager;", "getPrimaryClip") > 0)
    {
        profile(S_HIGH, "Clipper (crypto-address hijacker)", "Reads then overwrites the clipboard");
    }
    if (rootstr >= 2 && shell > 0 && (loader || g_elf))
    {
        profile(S_HIGH, "Root exploit / rooting trojan", "Many su/Magisk traces + shell execution + extra payload");
    }
    if (exfil > 0 && (has_perm("android.permission.READ_CONTACTS") || has_perm("android.permission.READ_SMS") || has_perm("android.permission.READ_CALL_LOG")))
    {
        profile(S_HIGH, "Info stealer / exfiltrator", "Exfiltration endpoint (Telegram/Discord/etc.) + personal-data permissions");
    }
    if (sms_out && !sms_in && has_perm("android.permission.SEND_SMS"))
    {
        profile(S_MED, "SMS trojan / premium-SMS", "Sends SMS without being able to read SMS: premium-rate fraud pattern");
    }
    if ((has_perm("android.permission.SYSTEM_ALERT_WINDOW") || has_perm("android.permission.USE_FULL_SCREEN_INTENT")) && g_boot && !sms_in)
    {
        profile(S_LOW, "Adware / PUA", "Overlay / full-screen + auto-start on boot: aggressive-ads pattern");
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

// ---- entry point ---------------------------------------------------------------------------

fn bool run(char[] filedata, String path)
{
    g_path = path;
    g_size = filedata.len;
    ui::step(sys::cat("File loaded (", sys::fmt_size(filedata.len), ")"));
    g_sha = sha::sha256_hex(filedata);
    ui::step("SHA-256 computed");

    zip::Zip outer;
    if (!zip::open(&outer, filedata))
    {
        g_zip = outer;
        rules::add(S_HIGH, "Archive", "Not a valid ZIP/APK", outer.error);
        return false;
    }
    if (zip::find(&outer, "AndroidManifest.xml") == null)
    {
        zip::ZipEntry* inner = pick_inner_apk(&outer);
        if (inner != null)
        {
            char[] ib = fetch(&outer, inner, 768 * 1024 * 1024);
            if (ib.len > 0)
            {
                zip::Zip innerzip;
                if (zip::open(&innerzip, ib))
                {
                    g_bundle = true;
                    g_inner_name = inner.name;
                    g_inner_sha = sha::sha256_hex(ib);
                    outer = innerzip;
                    ui::step(sys::cat("Split bundle detected: unwrapped ", g_inner_name, " (", sys::utoa(g_bundle_total, false), " APKs inside)"));
                }
            }
        }
    }
    g_zip = outer;
    g_zip_ok = true;
    ui::step(sys::cat("ZIP central directory read (", sys::utoa(g_zip.count, true), " entries)"));
    scan_entries();
    parse_manifest();
    parse_dex_all();
    probe_payloads();
    evaluate();
    ui::step("Heuristics and behaviour correlation evaluated");
    return true;
}
