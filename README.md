cat > README.md << 'EOF'
# dexscope

**Android DEX Bytecode & Manifest Inspector, written in pure C3.**

dexscope is a static analysis tool for Android malware triage. It extracts and parses `classes.dex`
and the binary `AndroidManifest.xml` directly from an APK, with **no dependency on Java-based tooling**
(no apktool, aapt, dex2jar, or JVM). Samples are analyzed statically and are never executed.

> **Status:** experimental. Detection is heuristic; results are indicators, not verdicts.

---

## Features

- **Manifest decoding (AXML):** permissions, components, intent-filters, SDK levels, and recovery of
  obfuscated attribute names through the resource-ID table.
- **DEX inspection:** header and Adler32 validation, string/type/method tables, class data, and a Dalvik
  bytecode walker that builds cross-references to sensitive API calls.
- **Dalvik disassembler:** decodes all instruction formats, resolves strings, types, fields, and methods,
  and flags sensitive API calls inline.
- **String decoding:** detects Base64, hex, and single-byte XOR encoded strings, including DEX, ELF, and
  ZIP payloads hidden behind them.
- **Archive analysis:** duplicate entry names, non-standard compression, encrypted entries, embedded
  payloads, and entropy-based detection of packed blobs.
- **Split bundle support:** `.xapk`, `.apks`, and `.apkm` bundles are unwrapped automatically.
- **Batch mode:** scan a folder or many files and get a ranked summary table.
- **Threat profiling:** correlates indicators into behavioral profiles with a graded severity.
- **Machine-readable output:** JSON for pipelines and SIEM ingestion.
- **Safe terminal output:** all sample-derived text is sanitized to prevent escape-sequence injection.

## Threat profiles

| Class | Example profiles |
|---|---|
| Critical | Accessibility-based RAT, banking trojan (overlay + accessibility), OTP stealer, Mirai-like IoT botnet, ransomware |
| High | SMS stealer, dropper / loader, packer stub, locker, cryptominer, clipper, info stealer, rooting trojan |
| Medium | SMS trojan / premium-SMS, stalkerware |
| Low | Adware / PUA |

## Build

Requires the [C3 compiler](https://c3-lang.org) (`c3c`) 0.7.x and a C toolchain.

```bash
git clone https://github.com/Kucing-Dev/Dexscope.git
cd Dexscope
c3c build
./out/dexscope --help
```

## Usage

```bash
dexscope app.apk                       # full report
dexscope app.apk -m                    # include the decoded AndroidManifest.xml
dexscope app.apk -s                    # list every IOC from the DEX string pool
dexscope app.apk -c all                # list classes (or -c com/example to filter)
dexscope app.apk -d sendTextMessage    # disassemble matching methods
dexscope app.apk -d Lcom/x/Y; -n 50    # raise the method limit
dexscope bundle.xapk                   # split bundles are unwrapped automatically
dexscope -b ~/samples                  # batch mode for a whole folder
dexscope -b a.apk b.xapk c.apks        # batch mode for specific files
dexscope app.apk -j > report.json      # JSON output
dexscope app.apk -x classes.dex -o c.dex   # extract an archive entry
dexscope app.apk --no-color            # plain output (also honors NO_COLOR)
```

### Options

| Option | Description |
|---|---|
| `-m`, `--manifest` | Dump the decoded AndroidManifest.xml |
| `-s`, `--strings` | Show every IOC from the DEX string pool |
| `-d`, `--disasm <filter>` | Disassemble methods whose `Lcls;->name` contains the filter |
| `-n`, `--limit <N>` | Maximum number of methods to disassemble (default 20) |
| `-c`, `--classes <filter>` | List matching classes (`all` for everything) |
| `-b`, `--batch` | Scan a folder or multiple files and print a summary table |
| `-j`, `--json` | JSON output |
| `-x`, `--extract <entry>` | Extract one entry from the archive |
| `-o <file>` | Output file for `--extract` |
| `--no-color` | Disable colors |
| `-h`, `--help` | Show help |

## Architecture
