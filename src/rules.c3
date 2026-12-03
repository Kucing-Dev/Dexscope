module dexscope::rules;
import dexscope::sys;

// ---------------------------------------------------------------------------
//  Heuristic rule base: dangerous permissions, sensitive APIs (xref from bytecode),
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
    { "android.permission.SEND_SMS", SEV_HIGH, "Sends SMS silently (premium-SMS fraud / smishing)" },
    { "android.permission.RECEIVE_SMS", SEV_HIGH, "Intercepts incoming SMS (OTP / 2FA theft)" },
    { "android.permission.READ_SMS", SEV_HIGH, "Reads all SMS (OTP, bank notifications)" },
    { "android.permission.WRITE_SMS", SEV_MED, "Modifies / deletes SMS" },
    { "android.permission.READ_CONTACTS", SEV_MED, "Harvests the contact list" },
    { "android.permission.READ_CALL_LOG", SEV_MED, "Reads the call log" },
    { "android.permission.PROCESS_OUTGOING_CALLS", SEV_MED, "Monitors / redirects outgoing calls" },
    { "android.permission.CALL_PHONE", SEV_MED, "Places calls without user interaction" },
    { "android.permission.RECORD_AUDIO", SEV_MED, "Records microphone audio" },
    { "android.permission.CAMERA", SEV_LOW, "Camera access" },
    { "android.permission.ACCESS_FINE_LOCATION", SEV_LOW, "Precise location" },
    { "android.permission.ACCESS_BACKGROUND_LOCATION", SEV_MED, "Background location tracking" },
    { "android.permission.READ_PHONE_STATE", SEV_LOW, "IMEI / phone number / SIM state" },
    { "android.permission.SYSTEM_ALERT_WINDOW", SEV_HIGH, "Screen overlay: phishing overlay / tapjacking" },
    { "android.permission.REQUEST_INSTALL_PACKAGES", SEV_HIGH, "Can install other APKs (dropper)" },
    { "android.permission.INSTALL_PACKAGES", SEV_CRIT, "Installs packages without confirmation (privileged)" },
    { "android.permission.DELETE_PACKAGES", SEV_MED, "Uninstalls other apps" },
    { "android.permission.REQUEST_DELETE_PACKAGES", SEV_LOW, "Requests uninstall of other apps" },
    { "android.permission.RECEIVE_BOOT_COMPLETED", SEV_LOW, "Auto-start on boot (persistence)" },
    { "android.permission.MANAGE_EXTERNAL_STORAGE", SEV_MED, "Full storage access (ransomware / stealer)" },
    { "android.permission.READ_EXTERNAL_STORAGE", SEV_LOW, "Reads external storage" },
    { "android.permission.QUERY_ALL_PACKAGES", SEV_MED, "Enumerates all installed apps" },
    { "android.permission.GET_ACCOUNTS", SEV_MED, "Enumerates device accounts" },
    { "android.permission.READ_LOGS", SEV_HIGH, "Reads system logs (data leakage)" },
    { "android.permission.DISABLE_KEYGUARD", SEV_MED, "Disables the keyguard" },
    { "android.permission.WRITE_SETTINGS", SEV_MED, "Changes system settings" },
    { "android.permission.WRITE_SECURE_SETTINGS", SEV_HIGH, "Changes secure settings (silently enables accessibility)" },
    { "android.permission.MODIFY_PHONE_STATE", SEV_HIGH, "Modifies phone state (privileged)" },
    { "android.permission.REORDER_TASKS", SEV_LOW, "Reorders tasks (used by UI overlays)" },
    { "android.permission.KILL_BACKGROUND_PROCESSES", SEV_LOW, "Kills other processes (e.g. antivirus)" },
    { "android.permission.USE_FULL_SCREEN_INTENT", SEV_LOW, "Full-screen activity from background" },
    { "android.permission.SEND_SMS_NO_CONFIRMATION", SEV_HIGH, "Sends SMS without confirmation (privileged)" },
    { "android.permission.PACKAGE_USAGE_STATS", SEV_MED, "Monitors the foreground app" },
    { "android.permission.GET_TASKS", SEV_LOW, "Monitors foreground app (overlay targeting)" },
    { "android.permission.READ_CALENDAR", SEV_LOW, "Reads the calendar" },
    { "android.permission.RECEIVE_WAP_PUSH", SEV_LOW, "Receives WAP push (used by old SMS trojans)" },
    { "android.permission.EXPAND_STATUS_BAR", SEV_LOW, "Controls the status bar" }
};

const ApiRule[*] API_RULES = {
    { "Landroid/telephony/SmsManager;", "sendTextMessage", SEV_HIGH, "SMS", "Sends SMS programmatically" },
    { "Landroid/telephony/SmsManager;", "sendMultipartTextMessage", SEV_HIGH, "SMS", "Sends multipart SMS programmatically" },
    { "Landroid/telephony/SmsManager;", "sendDataMessage", SEV_HIGH, "SMS", "Data-SMS (hidden C2 channel)" },
    { "Landroid/telephony/gsm/SmsManager;", "sendTextMessage", SEV_HIGH, "SMS", "Legacy SMS API" },
    { "Landroid/telephony/SmsMessage;", "createFromPdu", SEV_MED, "SMS", "Parses incoming SMS PDUs (SMS interceptor)" },
    { "Landroid/content/BroadcastReceiver;", "abortBroadcast", SEV_HIGH, "SMS", "Aborts broadcast: hides SMS from the user" },
    { "Landroid/telephony/TelephonyManager;", "getDeviceId", SEV_MED, "Fingerprint", "Reads IMEI / MEID" },
    { "Landroid/telephony/TelephonyManager;", "getImei", SEV_MED, "Fingerprint", "Reads IMEI" },
    { "Landroid/telephony/TelephonyManager;", "getSubscriberId", SEV_MED, "Fingerprint", "Reads IMSI" },
    { "Landroid/telephony/TelephonyManager;", "getLine1Number", SEV_MED, "Fingerprint", "Reads phone number" },
    { "Landroid/telephony/TelephonyManager;", "getSimSerialNumber", SEV_MED, "Fingerprint", "Reads SIM serial" },
    { "Ldalvik/system/DexClassLoader;", "<init>", SEV_HIGH, "Dynamic code", "Loads DEX/JAR at runtime (stage-2 payload)" },
    { "Ldalvik/system/InMemoryDexClassLoader;", "<init>", SEV_HIGH, "Dynamic code", "Loads DEX straight from memory (fileless)" },
    { "Ldalvik/system/PathClassLoader;", "<init>", SEV_LOW, "Dynamic code", "Custom ClassLoader" },
    { "Ljava/lang/Runtime;", "exec", SEV_HIGH, "Shell", "Executes shell commands" },
    { "Ljava/lang/ProcessBuilder;", "start", SEV_MED, "Shell", "Spawns external processes" },
    { "Ljava/lang/reflect/Method;", "invoke", SEV_LOW, "Reflection", "Reflective call (evades static analysis)" },
    { "Ljava/lang/Class;", "forName", SEV_LOW, "Reflection", "Loads classes by string name" },
    { "Landroid/app/admin/DevicePolicyManager;", "lockNow", SEV_HIGH, "Device admin", "Force-locks the screen (locker / ransomware)" },
    { "Landroid/app/admin/DevicePolicyManager;", "resetPassword", SEV_HIGH, "Device admin", "Resets device PIN / password" },
    { "Landroid/app/admin/DevicePolicyManager;", "wipeData", SEV_CRIT, "Device admin", "Factory-resets the device" },
    { "Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction", SEV_MED, "Accessibility", "Automated global action (auto-click / auto-grant)" },
    { "Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture", SEV_HIGH, "Accessibility", "Injects touch gestures" },
    { "Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction", SEV_MED, "Accessibility", "Clicks / fills input in other apps" },
    { "Landroid/content/pm/PackageManager;", "setComponentEnabledSetting", SEV_MED, "Evasion", "Hides launcher icon / disables components" },
    { "Landroid/content/pm/PackageInstaller;", "createSession", SEV_MED, "Dropper", "Installs packages via PackageInstaller" },
    { "Landroid/media/MediaRecorder;", "start", SEV_MED, "Surveillance", "Audio / video recording" },
    { "Landroid/media/AudioRecord;", "startRecording", SEV_MED, "Surveillance", "Raw audio recording" },
    { "Landroid/os/Debug;", "isDebuggerConnected", SEV_MED, "Anti-analysis", "Debugger detection" },
    { "Landroid/webkit/WebView;", "addJavascriptInterface", SEV_MED, "WebView", "JavaScript-to-native bridge" },
    { "Ljavax/crypto/Cipher;", "getInstance", SEV_LOW, "Crypto", "Encryption / decryption (C2, payload, ransomware)" },
    { "Landroid/util/Base64;", "decode", SEV_LOW, "Obfuscation", "Base64 decode (hidden strings / payloads)" },
    { "Ljava/lang/System;", "loadLibrary", SEV_INFO, "Native", "Loads a native library" },
    { "Ljava/lang/System;", "load", SEV_LOW, "Native", "Loads a native library from an absolute path" },
    { "Landroid/location/LocationManager;", "requestLocationUpdates", SEV_LOW, "Surveillance", "Location tracking" },
    { "Ljava/net/DatagramSocket;", "send", SEV_MED, "Network", "Raw UDP packets (flood / C2)" },
    { "Ljava/net/Socket;", "<init>", SEV_LOW, "Network", "Raw TCP socket (custom C2 / scanner)" },
    { "Landroid/content/ClipboardManager;", "setPrimaryClip", SEV_MED, "Clipper", "Overwrites clipboard (crypto-address hijacker)" },
    { "Landroid/content/ClipboardManager;", "getPrimaryClip", SEV_LOW, "Clipper", "Reads the clipboard" },
    { "Landroid/app/ActivityManager;", "getRunningTasks", SEV_LOW, "Overlay", "Monitors the foreground app" },
    { "Landroid/telecom/TelecomManager;", "placeCall", SEV_MED, "Telephony", "Places calls programmatically" },
    { "Landroid/view/WindowManager;", "addView", SEV_LOW, "Overlay", "Adds an overlay window" }
};

// pola harus huruf kecil (dicocokkan case-insensitive)
const StrRule[*] STR_RULES = {
    { "xc3511", "Botnet: Mirai default credential", SEV_HIGH },
    { "vizxv", "Botnet: Mirai default credential", SEV_HIGH },
    { "juantech", "Botnet: Mirai default credential", SEV_HIGH },
    { "/dev/watchdog", "Botnet: watchdog disable", SEV_HIGH },
    { "/proc/net/tcp", "Botnet: connection scanning", SEV_MED },
    { "udp flood", "Botnet: DDoS command", SEV_HIGH },
    { "syn flood", "Botnet: DDoS command", SEV_HIGH },
    { "http flood", "Botnet: DDoS command", SEV_HIGH },
    { "ddos", "Botnet: DDoS keyword", SEV_MED },
    { "wget http", "Botnet: payload download", SEV_MED },
    { "tftp", "Botnet: payload download", SEV_MED },
    { "gate.php", "C2: gate.php panel", SEV_MED },
    { "your phone is locked", "Ransom note", SEV_HIGH },
    { "send btc", "Ransom note", SEV_HIGH },
    { "api.telegram.org", "Exfil/C2: Telegram Bot", SEV_HIGH },
    { "discord.com/api/webhooks", "Exfil/C2: Discord webhook", SEV_HIGH },
    { "discordapp.com/api/webhooks", "Exfil/C2: Discord webhook", SEV_HIGH },
    { "pastebin.com", "Dead-drop: Pastebin", SEV_MED },
    { "ngrok", "Tunnel: ngrok", SEV_MED },
    { ".onion", "Tor hidden service", SEV_HIGH },
    { "stratum+tcp", "Cryptominer: stratum", SEV_HIGH },
    { "xmrig", "Cryptominer: XMRig", SEV_HIGH },
    { "coinhive", "Cryptominer: CoinHive", SEV_HIGH },
    { "/system/bin/su", "Root: su binary", SEV_MED },
    { "/system/xbin/su", "Root: su binary", SEV_MED },
    { "/sbin/su", "Root: su binary", SEV_MED },
    { "supersu", "Root: SuperSU", SEV_MED },
    { "magisk", "Root: Magisk", SEV_MED },
    { "busybox", "Root: BusyBox", SEV_LOW },
    { "chmod 7", "Shell: chmod", SEV_MED },
    { "pm install", "Shell: pm install", SEV_MED },
    { "pm disable", "Shell: pm disable", SEV_MED },
    { "frida", "Anti-analysis: Frida check", SEV_MED },
    { "xposed", "Anti-analysis: Xposed check", SEV_MED },
    { "/proc/self/maps", "Anti-analysis: memory maps", SEV_LOW },
    { "goldfish", "Anti-analysis: emulator check", SEV_LOW },
    { "ranchu", "Anti-analysis: emulator check", SEV_LOW },
    { "qemu", "Anti-analysis: emulator check", SEV_LOW },
    { "your files have been encrypted", "Ransom note", SEV_HIGH },
    { "decrypt your files", "Ransom note", SEV_HIGH },
    { "ransom", "Ransom keyword", SEV_MED },
    { "keylog", "Keylogger keyword", SEV_MED }
};

Finding[256] g_find;
uint g_nfind;
ApiHit[64] g_hits;
Ioc[200] g_iocs;
uint g_nioc;
uint g_ioc_total;
uint g_url_total;
uint g_floor;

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
    if (s < g_floor) s = g_floor;
    if (s > 100) s = 100;
    return s;
}

fn String verdict(uint sc)
{
    if (sc >= 70) return "LIKELY MALICIOUS";
    if (sc >= 45) return "HIGH RISK";
    if (sc >= 20) return "SUSPICIOUS";
    return "LOW RISK";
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
        if (s.len < 4000000 && is_b64(s)) add_ioc("Large Base64 blob", s, SEV_MED);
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
    else if (is_ipv4(s)) { add_ioc("IPv4 address", s, SEV_LOW); }
}
