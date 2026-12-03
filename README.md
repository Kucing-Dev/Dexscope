# dexscope - Android DEX Bytecode & Manifest Inspector (C3)

Extracts and parses `classes.dex` and the binary `AndroidManifest.xml` straight from an APK, with
**no Java-based tooling** (no apktool / aapt / dex2jar / JVM). Pure C3 + libc.

## Build
```
c3c build            # output: out/dexscope
```

## Usage
```
dexscope app.apk                       # full report
dexscope app.apk -m                    # + decoded AndroidManifest.xml
dexscope app.apk -s                    # + every IOC from the string pool
dexscope app.apk -c all                # list classes (or -c com/example)
dexscope app.apk -d sendTextMessage    # disassemble matching methods
dexscope app.apk -d Lcom/x/Y; -n 50    # up to 50 methods
dexscope bundle.xapk                   # XAPK / APKS / APKM bundles are unwrapped automatically
dexscope -b ~/samples                  # batch: whole folder (or: -b a.apk b.xapk ...)
dexscope app.apk -j > report.json      # JSON
dexscope app.apk -x classes.dex -o c.dex
NO_COLOR=1 dexscope app.apk            # or --no-color
```

## Features
- **Manifest (AXML)**: permissions, components, intent-filters, obfuscated attribute recovery via resource IDs.
- **DEX**: header + Adler32, string/type/method tables, class data, Dalvik bytecode walker with API xrefs.
- **Disassembler**: all Dalvik instruction formats, resolves strings / types / fields / methods, flags sensitive API calls.
- **String decoding**: Base64, hex and single-byte XOR strings; DEX/ELF/ZIP payloads hidden behind them.
- **Archive checks**: duplicate names, odd compression, encrypted entries, embedded / XOR / Base64 payloads, entropy.
- **XAPK / APKS**: auto-detects split bundles and analyzes the base APK.
- **Batch mode**: ranked summary table for many samples.
- **Threat profiles**: SMS stealer, banker, RAT, botnet, ransomware, miner, clipper, dropper, packer, adware, ...

## Layout (src/)
`sys` libc + helpers - `inflate` DEFLATE - `zip` archive reader - `axml` manifest parser - `dex` DEX parser -
`disasm` Dalvik disassembler - `decode` Base64/hex/XOR - `rules` detection rules - `analyzer` orchestration -
`batch` multi-file mode - `report` / `ui` CLI rendering - `sha` SHA-256 - `main` CLI.

## Safety
Static analysis only; samples are never executed. All sample-derived text is sanitized before printing
(terminal escape-injection safe). Analyze real malware inside an isolated VM.
