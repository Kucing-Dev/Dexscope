module dexscope::rules;
import dexscope::sys;

// ---------------------------------------------------------------------------
//  Basis aturan heuristik: izin berbahaya, API sensitif (di-xref dari bytecode),
//  pola IOC dalam string pool, plus penyimpanan temuan & skor risiko.
// ---------------------------------------------------------------------------

const int SEV_INFO = 0;
const int SEV_LOW = 1;
const int SEV_MED = 2;
const int SEV_HIGH = 3;
const int SEV_CRIT = 4;

struct PermRule { String name; int sev; String why; }
struct ApiRule { String cls; String name; int sev; String cat; String why; }
struct StrRule { String pat; String kind; int sev; }
struct Finding { int sev; String cat; String title; String detail; }
struct ApiHit { uint count; uint ncallers; String[4] ccls; String[4] cmeth; }
struct Ioc { String kind; String value; int sev; }

const PermRule[*] PERM_RULES = {
    { "android.permission.SEND_SMS", SEV_HIGH, "Kirim SMS diam-diam (premium-SMS fraud / smishing)" },
    { "android.permission.RECEIVE_SMS", SEV_HIGH, "Mencegat SMS masuk (pencurian OTP / 2FA)" },
    { "android.permission.READ_SMS", SEV_HIGH, "Membaca seluruh SMS (OTP, notifikasi bank)" },
    { "android.permission.WRITE_SMS", SEV_MED, "Memodifikasi / menghapus SMS" },
    { "android.permission.READ_CONTACTS", SEV_MED, "Memanen daftar kontak" },
    { "android.permission.READ_CALL_LOG", SEV_MED, "Membaca riwayat panggilan" },
    { "android.permission.PROCESS_OUTGOING_CALLS", SEV_MED, "Memantau / mengalihkan panggilan keluar" },
    { "android.permission.CALL_PHONE", SEV_MED, "Melakukan panggilan tanpa interaksi pengguna" },
    { "android.permission.RECORD_AUDIO", SEV_MED, "Merekam audio dari mikrofon" },
    { "android.permission.CAMERA", SEV_LOW, "Akses kamera" },
    { "android.permission.ACCESS_FINE_LOCATION", SEV_LOW, "Lokasi presisi" },
    { "android.permission.ACCESS_BACKGROUND_LOCATION", SEV_MED, "Pelacakan lokasi di latar belakang" },
    { "android.permission.READ_PHONE_STATE", SEV_LOW, "IMEI / nomor telepon / status SIM" },
    { "android.permission.SYSTEM_ALERT_WINDOW", SEV_HIGH, "Overlay layar: phishing overlay / tapjacking" },
    { "android.permission.REQUEST_INSTALL_PACKAGES", SEV_HIGH, "Dapat memasang APK lain (dropper)" },
    { "android.permission.INSTALL_PACKAGES", SEV_CRIT, "Instal paket tanpa konfirmasi (privileged)" },
    { "android.permission.DELETE_PACKAGES", SEV_MED, "Menghapus aplikasi lain" },
    { "android.permission.REQUEST_DELETE_PACKAGES", SEV_LOW, "Meminta uninstall aplikasi lain" },
    { "android.permission.RECEIVE_BOOT_COMPLETED", SEV_LOW, "Auto-start saat boot (persistence)" },
    { "android.permission.MANAGE_EXTERNAL_STORAGE", SEV_MED, "Akses penuh storage (ransomware / stealer)" },
    { "android.permission.READ_EXTERNAL_STORAGE", SEV_LOW, "Membaca storage eksternal" },
    { "android.permission.QUERY_ALL_PACKAGES", SEV_MED, "Enumerasi semua aplikasi terpasang" },
    { "android.permission.GET_ACCOUNTS", SEV_MED, "Enumerasi akun di perangkat" },
    { "android.permission.READ_LOGS", SEV_HIGH, "Membaca log sistem (kebocoran data)" },
    { "android.permission.DISABLE_KEYGUARD", SEV_MED, "Menonaktifkan kunci layar" },
    { "android.permission.WRITE_SETTINGS", SEV_MED, "Mengubah pengaturan sistem" },
    { "android.permission.WRITE_SECURE_SETTINGS", SEV_HIGH, "Mengubah secure settings (aktifkan accessibility diam-diam)" },
    { "android.permission.MODIFY_PHONE_STATE", SEV_HIGH, "Memodifikasi state telepon (privileged)" },
    { "android.permission.REORDER_TASKS", SEV_LOW, "Mengatur ulang task (dipakai overlay UI)" },
    { "android.permission.KILL_BACKGROUND_PROCESSES", SEV_LOW, "Mematikan proses lain (mis. antivirus)" },
    { "android.permission.USE_FULL_SCREEN_INTENT", SEV_LOW, "Activity layar penuh dari latar belakang" }
};

const ApiRule[*] API_RULES = {
    { "Landroid/telephony/SmsManager;", "sendTextMessage", SEV_HIGH, "SMS", "Mengirim SMS secara programatik" },
    { "Landroid/telephony/SmsManager;", "sendMultipartTextMessage", SEV_HIGH, "SMS", "Mengirim SMS panjang secara programatik" },
    { "Landroid/telephony/SmsManager;", "sendDataMessage", SEV_HIGH, "SMS", "Data-SMS (kanal C2 tersembunyi)" },
    { "Landroid/telephony/gsm/SmsManager;", "sendTextMessage", SEV_HIGH, "SMS", "API SMS legacy" },
    { "Landroid/telephony/SmsMessage;", "createFromPdu", SEV_MED, "SMS", "Parsing PDU SMS masuk (interseptor SMS)" },
    { "Landroid/content/BroadcastReceiver;", "abortBroadcast", SEV_HIGH, "SMS", "Memblokir broadcast: menyembunyikan SMS dari pengguna" },
    { "Landroid/telephony/TelephonyManager;", "getDeviceId", SEV_MED, "Fingerprint", "Mengambil IMEI / MEID" },
    { "Landroid/telephony/TelephonyManager;", "getImei", SEV_MED, "Fingerprint", "Mengambil IMEI" },
    { "Landroid/telephony/TelephonyManager;", "getSubscriberId", SEV_MED, "Fingerprint", "Mengambil IMSI" },
    { "Landroid/telephony/TelephonyManager;", "getLine1Number", SEV_MED, "Fingerprint", "Mengambil nomor telepon" },
    { "Landroid/telephony/TelephonyManager;", "getSimSerialNumber", SEV_MED, "Fingerprint", "Mengambil serial SIM" },
    { "Ldalvik/system/DexClassLoader;", "<init>", SEV_HIGH, "Dynamic code", "Memuat DEX/JAR saat runtime (payload tahap-2)" },
    { "Ldalvik/system/InMemoryDexClassLoader;", "<init>", SEV_HIGH, "Dynamic code", "Memuat DEX langsung dari memori (fileless)" },
    { "Ldalvik/system/PathClassLoader;", "<init>", SEV_LOW, "Dynamic code", "ClassLoader kustom" },
    { "Ljava/lang/Runtime;", "exec", SEV_HIGH, "Shell", "Mengeksekusi perintah shell" },
    { "Ljava/lang/ProcessBuilder;", "start", SEV_MED, "Shell", "Menjalankan proses eksternal" },
    { "Ljava/lang/reflect/Method;", "invoke", SEV_LOW, "Reflection", "Panggilan via refleksi (menghindari analisis statis)" },
    { "Ljava/lang/Class;", "forName", SEV_LOW, "Reflection", "Pemuatan kelas via nama string" },
    { "Landroid/app/admin/DevicePolicyManager;", "lockNow", SEV_HIGH, "Device admin", "Mengunci layar paksa (locker / ransomware)" },
    { "Landroid/app/admin/DevicePolicyManager;", "resetPassword", SEV_HIGH, "Device admin", "Reset PIN / password perangkat" },
    { "Landroid/app/admin/DevicePolicyManager;", "wipeData", SEV_CRIT, "Device admin", "Factory-reset perangkat" },
    { "Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction", SEV_MED, "Accessibility", "Aksi global otomatis (auto-click / auto-grant)" },
    { "Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture", SEV_HIGH, "Accessibility", "Menyuntikkan gestur sentuh" },
    { "Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction", SEV_MED, "Accessibility", "Klik / isi input aplikasi lain" },
    { "Landroid/content/pm/PackageManager;", "setComponentEnabledSetting", SEV_MED, "Evasion", "Menyembunyikan ikon launcher / menonaktifkan komponen" },
    { "Landroid/content/pm/PackageInstaller;", "createSession", SEV_MED, "Dropper", "Instalasi paket via PackageInstaller" },
    { "Landroid/media/MediaRecorder;", "start", SEV_MED, "Surveillance", "Perekaman audio / video" },
    { "Landroid/media/AudioRecord;", "startRecording", SEV_MED, "Surveillance", "Perekaman audio mentah" },
    { "Landroid/os/Debug;", "isDebuggerConnected", SEV_MED, "Anti-analysis", "Deteksi debugger" },
    { "Landroid/webkit/WebView;", "addJavascriptInterface", SEV_MED, "WebView", "Jembatan JavaScript ke native" },
    { "Ljavax/crypto/Cipher;", "getInstance", SEV_LOW, "Crypto", "Enkripsi / dekripsi (C2, payload, ransomware)" },
    { "Landroid/util/Base64;", "decode", SEV_LOW, "Obfuscation", "Decode Base64 (string / payload tersembunyi)" },
    { "Ljava/lang/System;", "loadLibrary", SEV_INFO, "Native", "Memuat library native" },
    { "Ljava/lang/System;", "load", SEV_LOW, "Native", "Memuat library native dari path absolut" },
    { "Landroid/location/LocationManager;", "requestLocationUpdates", SEV_LOW, "Surveillance", "Pelacakan lokasi" }
};

// pola harus huruf kecil (dicocokkan case-insensitive)
const StrRule[*] STR_RULES = {
    { "api.telegram.org", "Exfil/C2: Telegram Bot", SEV_HIGH },
    { "discord.com/api/webhooks", "Exfil/C2: Discord webhook", SEV_HIGH },
    { "discordapp.com/api/webhooks", "Exfil/C2: Discord webhook", SEV_HIGH },
    { "pastebin.com", "Dead-drop: Pastebin", SEV_MED },
    { "ngrok", "Tunnel: ngrok", SEV_MED },
    { ".onion", "Tor hidden service", SEV_HIGH },
    { "stratum+tcp", "Cryptominer: stratum", SEV_HIGH },
    { "xmrig", "Cryptominer: XMRig", SEV_HIGH },
    { "coinhive", "Cryptominer: CoinHive", SEV_HIGH },
    { "/system/bin/su", "Root: biner su", SEV_MED },
    { "/system/xbin/su", "Root: biner su", SEV_MED },
    { "/sbin/su", "Root: biner su", SEV_MED },
    { "supersu", "Root: SuperSU", SEV_MED },
    { "magisk", "Root: Magisk", SEV_MED },
    { "busybox", "Root: BusyBox", SEV_LOW },
    { "chmod 7", "Shell: chmod", SEV_MED },
    { "pm install", "Shell: pm install", SEV_MED },
    { "pm disable", "Shell: pm disable", SEV_MED },
    { "frida", "Anti-analysis: cek Frida", SEV_MED },
    { "xposed", "Anti-analysis: cek Xposed", SEV_MED },
    { "/proc/self/maps", "Anti-analysis: memory maps", SEV_LOW },
    { "goldfish", "Anti-analysis: cek emulator", SEV_LOW },
    { "ranchu", "Anti-analysis: cek emulator", SEV_LOW },
    { "qemu", "Anti-analysis: cek emulator", SEV_LOW },
    { "your files have been encrypted", "Catatan ransomware", SEV_HIGH },
    { "decrypt your files", "Catatan ransomware", SEV_HIGH },
    { "ransom", "Kata kunci ransomware", SEV_MED },
    { "keylog", "Kata kunci keylogger", SEV_MED }
};

Finding[256] g_find;
uint g_nfind;
ApiHit[64] g_hits;
Ioc[200] g_iocs;
uint g_nioc;
uint g_ioc_total;
uint g_url_total;

// ---- temuan & skor ----------------------------------------------------------

fn void add(int sev, String cat, String title, String detail)
{
    if (g_nfind >= 256) return;
    Finding* f = &g_find[g_nfind];
    g_nfind++;
    f.sev = sev;
    f.cat = cat;
    f.title = title;
    f.detail = detail;
}

fn uint weight(int sev)
{
    if (sev >= 4) return 22;
    if (sev == 3) return 12;
    if (sev == 2) return 5;
    if (sev == 1) return 2;
    return 0;
}

fn uint score()
{
    uint s = 0;
    for (uint i = 0; i < g_nfind; i++) s += weight(g_find[i].sev);
    if (s > 100) s = 100;
    return s;
}

fn String verdict(uint sc)
{
    if (sc >= 70) return "KEMUNGKINAN BERBAHAYA";
    if (sc >= 45) return "RISIKO TINGGI";
    if (sc >= 20) return "MENCURIGAKAN";
    return "RISIKO RENDAH";
}

fn uint count_sev(int sev)
{
    uint n = 0;
    for (uint i = 0; i < g_nfind; i++) if (g_find[i].sev == sev) n++;
    return n;
}

// ---- API xref ---------------------------------------------------------------

fn int api_find(String cls, String name)
{
    for (uint i = 0; i < API_RULES.len; i++)
    {
        if (sys::eq(cls, API_RULES[i].cls) && sys::eq(name, API_RULES[i].name)) return (int)i;
    }
    return -1;
}

fn void record_hit(int rule, String ccls, String cmeth)
{
    ApiHit* h = &g_hits[rule];
    h.count++;
    if (h.ncallers >= 4) return;
    for (uint i = 0; i < h.ncallers; i++)
    {
        if (sys::eq(h.ccls[i], ccls) && sys::eq(h.cmeth[i], cmeth)) return;
    }
    h.ccls[h.ncallers] = ccls;
    h.cmeth[h.ncallers] = cmeth;
    h.ncallers++;
}

fn uint api_count(String cls, String name)
{
    int r = api_find(cls, name);
    if (r < 0) return 0;
    return g_hits[r].count;
}

// ---- IOC dari string pool -----------------------------------------------------

fn bool is_ipv4(String s)
{
    uint octet = 0;
    uint digits = 0;
    uint dots = 0;
    uint first = 0;
    uint biggest = 0;
    for (usz i = 0; i < s.len; i++)
    {
        char c = s[i];
        if (c >= '0' && c <= '9')
        {
            octet = octet * 10 + (uint)(c - '0');
            digits++;
            if (digits > 3 || octet > 255) return false;
        }
        else if (c == '.' || (c == ':' && dots == 3))
        {
            if (digits == 0) return false;
            if (dots == 0) first = octet;
            if (octet > biggest) biggest = octet;
            if (c == ':')
            {
                // sisanya harus angka port
                for (usz k = i + 1; k < s.len; k++) if (s[k] < '0' || s[k] > '9') return false;
                return first != 0 && biggest > 20;
            }
            dots++;
            octet = 0;
            digits = 0;
        }
        else { return false; }
    }
    if (dots != 3 || digits == 0) return false;
    if (octet > biggest) biggest = octet;
    return first != 0 && biggest > 20;
}

fn bool noisy_url(String s)
{
    return sys::has(s, "schemas.android.com") || sys::has(s, "w3.org") || sys::has(s, "xmlpull.org")
        || sys::has(s, "apache.org") || sys::has(s, "ietf.org") || sys::has(s, "example.com")
        || sys::has(s, "android.com/") || sys::has(s, "developer.android");
}

fn bool is_b64(String s)
{
    for (usz i = 0; i < s.len; i++)
    {
        char c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
        if (!ok) return false;
    }
    return true;
}

fn void add_ioc(String kind, String value, int sev)
{
    g_ioc_total++;
    if (g_nioc >= 200) return;
    g_iocs[g_nioc].kind = kind;
    g_iocs[g_nioc].value = value;
    g_iocs[g_nioc].sev = sev;
    g_nioc++;
}

fn void scan_string(String s)
{
    if (s.len < 5) return;
    if (s.len >= 400)
    {
        if (s.len < 4000000 && is_b64(s)) add_ioc("Blob Base64 besar", s, SEV_MED);
        return;
    }
    for (uint i = 0; i < STR_RULES.len; i++)
    {
        if (sys::ihas(s, STR_RULES[i].pat))
        {
            add_ioc(STR_RULES[i].kind, s, STR_RULES[i].sev);
            return;
        }
    }
    if (sys::has(s, "http://") || sys::has(s, "https://"))
    {
        if (!noisy_url(s))
        {
            g_url_total++;
            add_ioc("URL", s, SEV_INFO);
        }
    }
    else if (is_ipv4(s)) { add_ioc("Alamat IPv4", s, SEV_LOW); }
}
