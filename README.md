# dexscope — Android DEX Bytecode & Manifest Inspector (C3)

Mengekstrak dan mem-parsing `classes.dex` serta `AndroidManifest.xml` biner langsung dari arsip APK,
**tanpa alat berbasis Java** (tanpa apktool/aapt/dex2jar/JVM). Murni C3 + libc.

## Build
```
c3c build            # memakai project.json  -> build/dexscope
# atau
c3c compile src/*.c3 -o dexscope
```
Target: C3 0.7.x. Terminal: truecolor + UTF-8 (Windows Terminal / iTerm2 / kitty / gnome-terminal).

## Pakai
```
dexscope sample.apk                 # laporan lengkap
dexscope sample.apk -m              # + dump AndroidManifest.xml berwarna
dexscope sample.apk -s              # + seluruh IOC string pool
dexscope sample.apk -j > out.json   # JSON untuk pipeline
dexscope sample.apk -x classes.dex -o classes.dex   # ekstrak entri tanpa unzip
NO_COLOR=1 dexscope sample.apk      # atau --no-color
```

## Arsitektur (src/)
| berkas | fungsi |
|---|---|
| `sys.c3` | binding libc minimal, pembaca byte aman-OOB, helper string, sanitasi UTF-8 terminal |
| `inflate.c3` | decoder DEFLATE (RFC 1951) buatan sendiri |
| `zip.c3` | EOCD → central directory → ekstraksi; deteksi nama ganda, kompresi aneh, enkripsi, signing block |
| `axml.c3` | parser Android Binary XML (string pool UTF-8/16, resource map, atribut, komponen, intent-filter) |
| `dex.c3` | header + Adler32, tabel string/type/method, class_data, **walker bytecode Dalvik** + xref pemanggil API |
| `rules.c3` | basis aturan: izin, API sensitif, pola IOC, skor |
| `analyzer.c3` | orkestrasi, probe payload (DEX/ELF/APK tersembunyi, entropi χ²), korelasi profil perilaku |
| `report.c3`, `ui.c3` | UI CLI modern + keluaran JSON |
| `sha.c3` | SHA-256 |

## Deteksi
- **Manifest**: izin berbahaya, AccessibilityService, Device Admin, NotificationListener, SMS_RECEIVED + priority,
  boot persistence, tanpa launcher, debuggable, targetSdk lama, atribut dikaburkan (dipulihkan via resource-ID).
- **Bytecode**: xref SMS, DexClassLoader/InMemoryDexClassLoader, Runtime.exec, refleksi, DevicePolicyManager,
  anti-debug, kripto, dll. + rasio identifier terobfuscate, checksum DEX.
- **Arsip**: duplikat nama, metode kompresi non-standar, entri terenkripsi, payload tertanam, APK tak bertanda tangan.
- **Profil**: SMS stealer, banking trojan, dropper, locker, stalkerware, packer stub.

## Keamanan
Analisis statis saja; sampel tidak pernah dieksekusi. Semua string dari sampel disanitasi sebelum dicetak
(anti terminal-escape-injection). Tetap analisis sampel nyata di VM terisolasi.
