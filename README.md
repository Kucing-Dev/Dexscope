<div align="center">

<img width="120" height="120" alt="dexscope-icon" src="https://github.com/user-attachments/assets/3d669992-0003-4dd7-a446-0a266f7ac7aa" />

# dexscope

**Android DEX Bytecode & Manifest Inspector, written in pure C3**

<!--Static malware triage for APKs with no JVM, no apktool, and no Java tooling.-->

![Language](https://img.shields.io/badge/language-C3-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20-lightgrey)
![Analysis](https://img.shields.io/badge/analysis-static%20only-success)
![Status](https://img.shields.io/badge/status-experimental-orange)

</div>

---

## Overview

dexscope extracts and parses `classes.dex` and the binary `AndroidManifest.xml` directly from an APK
(or an XAPK / APKS bundle), then correlates the findings into a graded risk score and behavioral threat
profiles. Everything, including the ZIP reader, DEFLATE decoder, binary XML parser, DEX parser, and Dalvik
disassembler, is implemented from scratch in C3 with only libc as a dependency.

Samples are analyzed **statically** and are never executed.

> **Status:** experimental. Detection is heuristic, so treat results as indicators rather than verdicts.

## Table of contents

- [Features](#features)
- [Threat profiles](#threat-profiles)
- [Installation](#installation)
- [Usage](#usage)
- [Command-line options](#command-line-options)
- [Example workflow](#example-workflow)
- [How scoring works](#how-scoring-works)
- [Architecture](#architecture)
- [Limitations](#limitations)
- [Responsible use](#responsible-use)
- [Contributing](#contributing)
- [License](#license)

## Features

| Area | Capability |
|---|---|
| **Manifest** | Decodes binary XML (AXML): permissions, components, intent-filters, SDK levels. Recovers obfuscated attribute names through the resource-ID table. |
| **DEX** | Header and Adler32 validation, string/type/method tables, class data, and a bytecode walker that builds cross-references to sensitive API calls. |
| **Disassembler** | Decodes every Dalvik instruction format, resolves strings, types, fields, and methods, and flags sensitive API calls inline. |
| **String decoding** | Detects Base64, hex, and single-byte XOR strings, including DEX, ELF, and ZIP payloads hidden behind them. |
| **Archive checks** | Duplicate entry names, non-standard compression, encrypted entries, embedded payloads, and entropy-based detection of packed blobs. |
| **Bundles** | Automatically unwraps `.xapk`, `.apks`, and `.apkm` split bundles. |
| **Batch mode** | Scans a folder or many files and prints a ranked summary table. |
| **Output** | Colorized terminal reports and JSON for pipelines or SIEM ingestion. |
| **Safety** | All sample-derived text is sanitized to prevent terminal escape-sequence injection. |

## Threat profiles

Indicators are correlated into behavioral profiles with a severity class.

| Class | Profiles |
|---|---|
| **Critical** | Accessibility-based spyware / RAT, banking trojan (overlay + accessibility), OTP stealer, Mirai-like IoT botnet, ransomware |
| **High** | SMS stealer, dropper / loader, packer stub, locker, cryptominer, clipper, info stealer, rooting trojan |
| **Medium** | SMS trojan / premium-SMS, stalkerware |
| **Low** | Adware / PUA |

## Installation

### Requirements

- [C3 compiler](https://c3-lang.org) (`c3c`) 0.7.x
- A C toolchain (`gcc` or `clang`) and libc
- A terminal with truecolor and UTF-8 support

### Build

```bash
git clone https://github.com/Kucing-Dev/Dexscope.git
cd Dexscope
c3c build
./out/dexscope --help
```

The binary is produced at `out/dexscope`. Copy it anywhere on your `PATH` to use it system-wide:

```bash
mkdir -p ~/bin
cp out/dexscope ~/bin/
```

## Usage

```bash
dexscope <file.apk | .xapk | .apks> [options]
dexscope -b <folder | file...>
```

Common tasks:

```bash
dexscope app.apk                            # full report
dexscope app.apk -m                         # include the decoded AndroidManifest.xml
dexscope app.apk -s                         # list every IOC from the DEX string pool
dexscope app.apk -c all                     # list classes (or -c com/example to filter)
dexscope app.apk -d sendTextMessage -n 5    # disassemble matching methods
dexscope bundle.xapk                        # split bundles are unwrapped automatically
dexscope -b ~/samples                       # batch mode for a whole folder
dexscope -b a.apk b.xapk c.apks             # batch mode for specific files
dexscope app.apk -j > report.json           # JSON output
dexscope app.apk -x classes.dex -o c.dex    # extract an archive entry
dexscope app.apk --no-color                 # plain output (also honors NO_COLOR)
```

## Command-line options

| Option | Description |
|---|---|
| `-m`, `--manifest` | Dump the decoded `AndroidManifest.xml` |
| `-s`, `--strings` | Show every IOC from the DEX string pool |
| `-d`, `--disasm <filter>` | Disassemble methods whose `Lcls;->name` contains the filter |
| `-n`, `--limit <N>` | Maximum number of methods to disassemble (default `20`) |
| `-c`, `--classes <filter>` | List matching classes (`all` for everything) |
| `-b`, `--batch` | Scan a folder or multiple files and print a summary table |
| `-j`, `--json` | JSON output |
| `-x`, `--extract <entry>` | Extract one entry from the archive |
| `-o <file>` | Output file for `--extract` |
| `--no-color` | Disable colors (also honors the `NO_COLOR` environment variable) |
| `-h`, `--help` | Show help |

## Example workflow

A typical triage session:

```bash
# 1. Get the overall picture and risk score
dexscope suspicious.apk | less -R

# 2. Inspect the manifest
dexscope suspicious.apk -m

# 3. Find the classes of interest
dexscope suspicious.apk -c Sms

# 4. Read the bytecode of a sensitive method
dexscope suspicious.apk -d sendTextMessage -n 3

# 5. Triage a whole folder of samples
dexscope -b ~/samples
```

## How scoring works

Every finding has a severity, and the total score is the weighted sum (capped at 100).

| Severity | Weight |
|---|---|
| Critical | 22 |
| High | 12 |
| Medium | 5 |
| Low | 2 |
| Info | 0 |

Behavioral profiles also enforce a **minimum score**, so a clearly dangerous sample cannot end up with a
low score just because it has few individual findings.

| Highest profile class | Minimum score | Verdict |
|---|---|---|
| Critical | 70 | LIKELY MALICIOUS |
| High | 45 | HIGH RISK |
| Medium | 20 | SUSPICIOUS |
| none / Low | 0 | LOW RISK |

## Architecture

```
src/
  sys.c3       libc bindings, bounds-safe readers, string helpers, terminal sanitization
  inflate.c3   DEFLATE (RFC 1951) decoder
  zip.c3       ZIP / APK reader
  axml.c3      Android binary XML parser
  dex.c3       DEX parser and bytecode walker
  disasm.c3    Dalvik disassembler
  decode.c3    Base64 / hex / XOR decoding
  rules.c3     detection rules and scoring
  analyzer.c3  analysis pipeline and behavioral correlation
  batch.c3     multi-file mode
  report.c3    report rendering and JSON output
  ui.c3        terminal UI toolkit
  sha.c3       SHA-256
  main.c3      command-line interface
```

Pipeline: `read file` → `unwrap bundle` → `ZIP` → `AXML` → `DEX` → `payload probe` → `correlate` → `report`.

## Limitations

- Heuristic static analysis: packed, encrypted, or runtime-loaded code can evade detection.
- Rules target common Android threat families and need extension for new ones.
- Native (ELF) payloads are detected but not disassembled.
- Signature presence is reported, but signatures are not cryptographically verified.
- Batch directory scanning uses `find` (Linux and macOS); on other systems, pass files explicitly.

## Responsible use

dexscope is intended for security research, incident response, and education.

- Analyze real malware only inside an isolated environment such as a virtual machine.
- Never install or execute samples on a personal or production device.
- Do not commit live malware samples to this repository.

## Contributing

Issues and pull requests are welcome. Useful contributions include new detection rules, support for
additional bundle formats, improved obfuscation handling, and test samples that are safe to share.

## License

Add a `LICENSE` file before publishing. MIT is a common choice for tools like this.
