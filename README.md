# Eden Eternal: Horizon — Runtime Key Dumper & EVF1/EPK1/EVFT VFS Unpacker

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20(x64)-3776AB?logo=python&logoColor=white)
![Platform Windows](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows&logoColor=white)
![Frida 16+](https://img.shields.io/badge/Frida-16.0%2B-EF4444)
![Crypto AES-256-GCM](https://img.shields.io/badge/Crypto-AES--256--GCM%20%7C%20HKDF--SHA256-10B981)
![Purpose Research](https://img.shields.io/badge/Purpose-Educational%20%26%20Research-6366F1)

**Eden Eternal: Horizon** (X-Legend) reverse engineering and asset extraction toolkit. Combines a version-independent Windows x64 `.pdata` PE auto-resolver, a Frida-based runtime VFS master key dumper with `Launcher.exe` / `Horizon.dll` anti-tamper bypass, and a standalone multithreaded `EVF1`/`EPK1`/`EVFT` archive unpacker for `gamedata.vfs`.

> **Disclaimer (Educational & Research Use Only)**
>
> This repository is provided strictly for educational purposes, reverse engineering research, interoperability study, and local client asset preservation/datamining on files you legitimately possess.
> - **No copyrighted game binaries, assets, indexes, or live encryption keys are hosted in this repository.**
> - You are solely responsible for ensuring compliance with applicable local laws, software licenses, and third-party Terms of Service / EULA.

---

## Table of Contents

- [Overview](#overview)
- [Toolkit Components](#toolkit-components)
- [Runtime Architecture & File Formats](#runtime-architecture--file-formats)
  - [Key Capture Pipeline](#key-capture-pipeline)
  - [Version-Independent PE Resolution](#version-independent-pe-resolution)
  - [EVF1 / EPK1 / EVFT Container Specification](#evf1--epk1--evft-container-specification)
- [Prerequisites & Installation](#prerequisites--installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
  - [horizon_key_dumper.py](#horizon_key_dumperpy)
  - [horizon_unpacker.py](#horizon_unpackerpy)
  - [pe_resolver.py](#pe_resolverpy)
- [Running Tests](#running-tests)

---

## Overview

Modern **Eden Eternal: Horizon** clients store game assets (`data/`, UI, textures, configs) inside an encrypted virtual file system (`gamedata.vfs`) rather than loose legacy archives. This toolkit automates:

1. **Dynamic PE target resolution** (`Launcher.exe`, `Horizon.exe`, `Horizon.dll`) without hardcoded patch offsets.
2. **Runtime master key extraction** via Frida instrumentation, suspended child-process parking, and anti-tamper neutralization.
3. **High-speed offline VFS inspection & asset extraction** using `HKDF-SHA256`, `AES-256-GCM`, and raw `DEFLATE` across multiple worker threads.

---

## Toolkit Components

| File | Role |
| --- | --- |
| `pe_resolver.py` | Version-independent Windows x64 PE analyzer (`PEAutoResolver`) using `.pdata` Exception Directory unwind chains (`UNW_FLAG_CHAININFO`) and `.text`/`.rdata` xrefs. |
| `horizon_key_dumper.py` | Frida runtime VFS key dumper and anti-tamper bypass (`Launcher.exe` -> `Horizon.exe` -> `Horizon.dll`) outputting `horizon_vfs_key.json`. |
| `horizon_unpacker.py` | Standalone multithreaded `EVF1`/`EPK1`/`EVFT` container inspector, entry lister, and asset extractor (`gamedata.vfs`). |
| `test_tools.py` | Synthetic `EVF1`/`EPK1`/`EVFT` roundtrip verification, suspended-process Frida attach test, and optional live game directory checks. |
| `requirements.txt` | Python package dependencies (`frida`, `pefile`, `pycryptodome`). |

---

## Runtime Architecture & File Formats

### Key Capture Pipeline

1. **Launcher Instrumentation**: Spawns (or attaches to) `Launcher.exe` via Frida, bypassing debugger checks and pre-play CDN update/completeness gates (`checking_before_play`, `update_restart_required`) unless `--no-skip-update-check` is set.
2. **Suspended Child Interception**: Intercepts `Horizon.exe` creation in `CREATE_SUSPENDED` state and parks the entry point cleanly across Windows loader initialization so Frida attaches before `Horizon.dll` initializes.
3. **Anti-Tamper Neutralization**: Neutralizes `Horizon.dll` protections (`fatal_violation`, `security_init`, `security_watchdog`, debugger queries).
4. **Master Key Verification**: Captures the 32-byte VFS master key from memory, validates it against `gamedata.vfs`, and writes the JSON output (`horizon_vfs_key.json`).

### Version-Independent PE Resolution

`pe_resolver.py` avoids brittle hardcoded RVAs across game patches by parsing x64 PE `IMAGE_DIRECTORY_ENTRY_EXCEPTION` (`.pdata`) entries, walking `UNW_FLAG_CHAININFO` (`0x04`) unwind records back to each function root, and matching `.rdata` string and code cross-references in `.text`.

### EVF1 / EPK1 / EVFT Container Specification

- **`EVF1` Container Header (32 bytes)**: Magic `EVF1`, version `1`, flags `0`, 64-bit `generation`, and 16 reserved zero bytes.
- **`EVFT` Footer (64 bytes)**: Magic `EVFT`, version `1`, flags `0`, index offset, index size, index generation, and expected 32-byte `SHA-256` digest of the encrypted index blob.
- **`EPK1` Encrypted Object (36-byte header + blocks)**:
  - Header: Magic `EPK1`, version `1`, flags `0`, `block_size`, `plaintext_size`, and 16-byte per-object `salt`.
  - Key Derivation: `HKDF-SHA256` using the 16-byte `salt`, 32-byte `master_key`, and info label `eternal-launcher/epk1/object-key`.
  - Block Decryption: Each block carries a 32-bit length/compression word (bit 31 signals raw `DEFLATE` with `wbits=-15`), ciphertext, and 16-byte `AES-256-GCM` authentication tag, using a 96-bit nonce (`0x00000000` + little-endian 64-bit block index) and AAD (`header || block_index_u64 || is_final_u8`).

---

## Prerequisites & Installation

- **OS**: Windows (64-bit)
- **Python**: Python 3.10+ (64-bit)
- **Privileges**: `Launcher.exe` and `Horizon.exe` embed `requireAdministrator` in their PE manifests, so run `horizon_key_dumper.py` from an **Administrator** PowerShell/Command Prompt (or pass `--elevate`).

Install dependencies:

```powershell
git clone https://github.com/S0Ho0/eden-eternal-horizon-vfs-tools.git
cd eden-eternal-horizon-vfs-tools
pip install -r requirements.txt
```

Optionally set `HORIZON_GAME_DIR` once in your terminal session so `--game-dir` (and live tests / `pe_resolver.py`) pick up your game folder automatically:

```powershell
$env:HORIZON_GAME_DIR = "D:\Games\Eden Eternal Horizon"
```

---

## Quick Start

### 1. Dump the Runtime VFS Master Key

Recommended (spawns `Launcher.exe` under Frida and bypasses pre-play update/restart popups):

```powershell
python horizon_key_dumper.py --game-dir "D:\Games\Eden Eternal Horizon" --out horizon_vfs_key.json
```

If `HORIZON_GAME_DIR` is already set, `--game-dir` can be omitted:

```powershell
python horizon_key_dumper.py --out horizon_vfs_key.json
```

Click **Play** in the Launcher window if it does not auto-launch (`--fast-play` launches headless via `--headless=play --no-self-update` and bypasses loose-file checks).

### 2. Inspect, List, and Unpack `gamedata.vfs`

Inspect container header/footer metadata and index `SHA-256` (no key required):

```powershell
python horizon_unpacker.py inspect "D:\Games\Eden Eternal Horizon\gamedata.vfs"
```

List packed entries and optionally dump the decrypted JSON index:

```powershell
python horizon_unpacker.py list "D:\Games\Eden Eternal Horizon\gamedata.vfs" --key horizon_vfs_key.json --filter "data/**" --limit 100 --dump-index index.json
```

Extract all assets (or a glob-filtered subset) with multithreaded workers and SHA-256 verification:

```powershell
python horizon_unpacker.py unpack "D:\Games\Eden Eternal Horizon\gamedata.vfs" --key horizon_vfs_key.json --out ".\unpacked_assets" --workers 8 --verify
```

---

## CLI Reference

### `horizon_key_dumper.py`

```text
python horizon_key_dumper.py [--game-dir GAME_DIR] [--out OUT] [--timeout TIMEOUT]
                             [--wait-game] [--fast-play] [--attach-launcher]
                             [--no-skip-update-check] [--keep-running] [--elevate]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--game-dir GAME_DIR` | `$HORIZON_GAME_DIR` | Path to the Eden Eternal: Horizon game directory (required unless `HORIZON_GAME_DIR` is set). |
| `--out OUT` | `horizon_vfs_key.json` | Output JSON file path for the captured VFS key. |
| `--timeout TIMEOUT` | `600` | Timeout in seconds to wait for Play / key capture. |
| `--wait-game` | `false` | Attach to `Horizon.exe` when launched manually instead of spawning `Launcher.exe`. |
| `--fast-play` | `false` | Launch with `--headless=play --no-self-update` and bypass loose-file completeness checks. |
| `--attach-launcher` | `false` | Attach to an already-running `Launcher.exe` instance instead of spawning a new one. |
| `--no-skip-update-check` | `false` | Allow `Launcher.exe` to enforce pre-play CDN update/completeness checks instead of bypassing them. |
| `--keep-running` | `false` | Do not terminate `Launcher.exe` / `Horizon.exe` after dumping the key. |
| `--elevate` | `false` | Prompt Windows UAC elevation if not already running as Administrator. |

### `horizon_unpacker.py`

Subcommands: `inspect`, `list`, `unpack`.

- **`inspect`** (`python horizon_unpacker.py inspect [--no-hash] <vfs>`):
  - `--no-hash`: Skip computing the 7.8 MB index `SHA-256` digest.
- **`list`** (`python horizon_unpacker.py list --key <KEY> [--filter <GLOB>] [--limit <N>] [--dump-index <PATH>] <vfs>`):
  - `--key KEY` *(required)*: 64-character hex master key (optional `0x` prefix) or path to key JSON (`master_key_hex`, `master_key`, or `key` field).
  - `--filter FILTER`: Glob filter (e.g., `data/**`).
  - `--limit LIMIT`: Maximum entry paths to print (default `50`; `0` prints all).
  - `--dump-index DUMP_INDEX`: Save decrypted JSON index to disk.
- **`unpack`** (`python horizon_unpacker.py unpack --key <KEY> --out <OUT> [--filter <GLOB>] [--workers <N>] [--verify] [--dump-index <PATH>] <vfs>`):
  - `--key KEY` *(required)*: 64-character hex master key or path to key JSON.
  - `--out OUT` *(required)*: Output directory for extracted assets.
  - `--filter FILTER`: Glob filter (e.g., `data/**`).
  - `--workers WORKERS`: Parallel extraction worker threads (default `8`).
  - `--verify`: Verify `SHA-256` of every extracted file against index metadata.
  - `--dump-index DUMP_INDEX`: Save decrypted JSON index to disk.

### `pe_resolver.py`

Print resolved RVAs and SHA-256 hashes for `Launcher.exe`, `Horizon.exe`, and `Horizon.dll` as JSON:

```powershell
python pe_resolver.py "D:\Games\Eden Eternal Horizon"
```

If no positional `<game_dir>` argument is passed, `pe_resolver.py` reads `HORIZON_GAME_DIR` from the environment (exiting with status `2` if unset or missing).

---

## Running Tests

Run the synthetic container roundtrip and suspended-process Frida attach tests (no game files required):

```powershell
python test_tools.py
```

When `HORIZON_GAME_DIR` is unset or does not exist, `test_real_binaries_and_vfs_header` safely reports `[SKIP]`. To also run live PE resolution and `gamedata.vfs` header verification against your local client:

```powershell
$env:HORIZON_GAME_DIR = "D:\Games\Eden Eternal Horizon"
python test_tools.py
```
