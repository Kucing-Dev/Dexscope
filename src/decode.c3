module dexscope::decode;
import dexscope::sys;

// ---------------------------------------------------------------------------
//  Detects and decodes simple string obfuscation: Base64, hex and single-byte XOR.
//  Also recognises DEX / ELF / ZIP payloads hidden behind those encodings.
// ---------------------------------------------------------------------------

struct Decoded
{
    bool ok;
    String kind;
    String text;
    int sev;
}

const String[*] KEYWORDS = { "http", "://", ".com", "android", "/system", "sms", "root", "cmd", "pass", "token", "/data/" };

fn int b64v(char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

fn int hexv(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

fn bool b64_chars(String s)
{
    for (usz i = 0; i < s.len; i++)
    {
        if (b64v(s[i]) < 0 && s[i] != '=') return false;
    }
    return true;
}

fn bool hex_chars(String s)
{
    for (usz i = 0; i < s.len; i++)
    {
        if (hexv(s[i]) < 0) return false;
    }
    return true;
}

// Returns decoded length, or 0 when `s` is not valid Base64. dst must hold s.len bytes.
fn usz b64_decode(String s, char* dst)
{
    usz n = s.len;
    if (n < 4 || n % 4 != 0) return 0;
    usz pad = 0;
    if (s[n - 1] == '=') pad++;
    if (s[n - 2] == '=') pad++;
    usz w = 0;
    for (usz i = 0; i < n; i += 4)
    {
        int v0 = b64v(s[i]);
        int v1 = b64v(s[i + 1]);
        int v2 = 0;
        int v3 = 0;
        if (s[i + 2] != '=') v2 = b64v(s[i + 2]);
        if (s[i + 3] != '=') v3 = b64v(s[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return 0;
        uint triple = ((uint)v0 << 18) | ((uint)v1 << 12) | ((uint)v2 << 6) | (uint)v3;
        dst[w] = (char)((triple >> 16) & 0xFF);
        dst[w + 1] = (char)((triple >> 8) & 0xFF);
        dst[w + 2] = (char)(triple & 0xFF);
        w += 3;
    }
    if (pad > w) return 0;
    return w - pad;
}

fn bool mostly_text(char* p, usz n, uint pct)
{
    if (n == 0) return false;
    usz good = 0;
    for (usz i = 0; i < n; i++)
    {
        char c = p[i];
        if ((c >= 0x20 && c < 0x7f) || c == 10 || c == 13 || c == 9) good++;
    }
    return good * 100 >= n * (usz)pct;
}

fn bool all_printable(char* p, usz n)
{
    for (usz i = 0; i < n; i++)
    {
        if (p[i] < 0x20 || p[i] >= 0x7f) return false;
    }
    return true;
}

fn String payload_kind(char* p, usz n)
{
    if (n < 4) return "";
    if (p[0] == 'd' && p[1] == 'e' && p[2] == 'x' && p[3] == '\n') return "DEX";
    if (p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') return "ELF";
    if (p[0] == 'P' && p[1] == 'K' && p[2] == 3 && p[3] == 4) return "ZIP/APK";
    return "";
}

fn bool has_keyword(String t)
{
    for (usz i = 0; i < KEYWORDS.len; i++)
    {
        if (sys::ihas(t, KEYWORDS[i])) return true;
    }
    return false;
}

fn Decoded try_xor(String s)
{
    Decoded r;
    usz n = s.len;
    char* buf = sys::alloc(n);
    for (uint key = 1; key < 256; key++)
    {
        char k = (char)key;
        for (usz i = 0; i < n; i++) buf[i] = (char)(s[i] ^ k);
        if (!all_printable(buf, n)) continue;
        String t = sys::view(buf, n);
        if (has_keyword(t))
        {
            r.ok = true;
            r.kind = sys::cat("Decoded: XOR key 0x", sys::htoa(key, 2));
            r.text = sys::clone_str(t);
            r.sev = 2;
            sys::c_free(buf);
            return r;
        }
    }
    sys::c_free(buf);
    return r;
}

// Inspect one string-pool entry. Returns ok=false when nothing interesting was decoded.
fn Decoded inspect(String s)
{
    Decoded r;
    if (s.len < 12 || s.len > 8192) return r;

    // 1) Base64
    if (s.len >= 16 && b64_chars(s))
    {
        char* buf = sys::alloc(s.len);
        usz n = b64_decode(s, buf);
        if (n >= 4)
        {
            String pk = payload_kind(buf, n);
            if (pk.len > 0)
            {
                r.ok = true;
                r.kind = sys::cat("Payload: Base64 -> ", pk);
                r.text = sys::cat(sys::utoa(n, true), " bytes decoded");
                r.sev = 3;
                sys::c_free(buf);
                return r;
            }
            if (n >= 6 && mostly_text(buf, n, 95))
            {
                r.ok = true;
                r.kind = "Decoded: Base64";
                r.text = sys::clone_str(sys::view(buf, n));
                r.sev = 1;
                sys::c_free(buf);
                return r;
            }
        }
        sys::c_free(buf);
    }

    // 2) Hex
    if (s.len >= 16 && s.len % 2 == 0 && hex_chars(s))
    {
        usz n = s.len / 2;
        char* buf = sys::alloc(n);
        for (usz i = 0; i < n; i++) buf[i] = (char)((hexv(s[i * 2]) << 4) | hexv(s[i * 2 + 1]));
        String pk = payload_kind(buf, n);
        if (pk.len > 0)
        {
            r.ok = true;
            r.kind = sys::cat("Payload: Hex -> ", pk);
            r.text = sys::cat(sys::utoa(n, true), " bytes decoded");
            r.sev = 3;
            sys::c_free(buf);
            return r;
        }
        if (n >= 6 && mostly_text(buf, n, 95))
        {
            r.ok = true;
            r.kind = "Decoded: Hex";
            r.text = sys::clone_str(sys::view(buf, n));
            r.sev = 1;
            sys::c_free(buf);
            return r;
        }
        sys::c_free(buf);
    }

    // 3) Single-byte XOR on strings that look scrambled
    if (s.len <= 512)
    {
        usz bad = 0;
        for (usz i = 0; i < s.len; i++)
        {
            if (s[i] < 0x20 || s[i] >= 0x7f) bad++;
        }
        if (bad * 3 >= s.len) return try_xor(s);
    }
    return r;
}

// Whole-file Base64 blob (e.g. an asset that is a Base64-encoded DEX). Returns "" if none.
fn String b64_blob_kind(char[] d)
{
    if (d.len < 64) return "";
    char[64] head;
    usz w = 0;
    usz i = 0;
    while (i < d.len && w < 64)
    {
        char c = d[i];
        i++;
        if (c == 10 || c == 13) continue;
        if (b64v(c) < 0 && c != '=') return "";
        head[w] = c;
        w++;
    }
    if (w < 64) return "";
    char[64] dec;
    String hs = sys::view(&head[0], 64);
    usz n = b64_decode(hs, &dec[0]);
    if (n < 4) return "";
    return payload_kind(&dec[0], n);
}

// Looks for a single-byte XOR key that turns the first bytes into a DEX / ELF / ZIP magic.
fn uint xor_magic(char[] d, String* kind)
{
    if (d.len < 4) return 0;
    for (uint key = 1; key < 256; key++)
    {
        char k = (char)key;
        char b0 = (char)(d[0] ^ k);
        char b1 = (char)(d[1] ^ k);
        char b2 = (char)(d[2] ^ k);
        char b3 = (char)(d[3] ^ k);
        if (b0 == 'd' && b1 == 'e' && b2 == 'x' && b3 == '\n')
        {
            *kind = "DEX";
            return key;
        }
        if (b0 == 0x7f && b1 == 'E' && b2 == 'L' && b3 == 'F')
        {
            *kind = "ELF";
            return key;
        }
        if (b0 == 'P' && b1 == 'K' && b2 == 3 && b3 == 4)
        {
            *kind = "ZIP/APK";
            return key;
        }
    }
    return 0;
}
