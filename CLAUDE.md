# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

AirJack is a Wi-Fi security-testing toolkit. Four standalone Python scripts (plus
a bash launcher), no package layout, no build step. Each script has its own
argparse CLI and its own README. `airjack.py` is the orchestrator; the others are
helpers that can also run on their own.

- `airjack.py` — orchestrator. Scans, picks a target, drives a capture backend,
  converts the pcap with `hcxpcapngtool`, then runs `hashcat`. On macOS it scans
  with CoreWLAN and drives AirSnare/zizzania over `sudo` (entry via the
  `./airjack` launcher). On Linux it runs under `sudo` and routes scan/interface/
  capture through `wifi_linux.py` (see "Linux support" below).
- `wifi_linux.py` — Linux Wi-Fi backend (`LinuxWiFi`): `iw`-based scan + parser,
  monitor-mode/channel control, and a scapy-based `capture_handshake`. Yields the
  same network-dict shape the macOS path produces. Importable/testable anywhere.
- `airdetect.py` — passive 802.11 scanner (Linux *and* macOS) built on scapy.
  Parses beacons/probe responses for RSN/WPA IEs; has a full curses-style live TUI
  (`permanent_scan_mode`) with popups, column config, and per-AP menus.
- `connect.py` — macOS recovery helper: pulls an interface out of monitor mode and
  reconnects to a normal network. Use after a capture leaves Wi-Fi wedged.
- `getvendors.py` — regenerates `oui-vendors.json` (the MAC→vendor DB, ~2 MB,
  checked in) from the sources in `vendor-sources.conf` plus `vendor-custom.txt`.

## Commands

```bash
# Run airjack (launcher picks the right Python — see below)
./airjack [options]                 # macOS
sudo python3 airjack.py [options]   # Linux (needs root; see "Linux support")

# Tests — plain scripts, NOT pytest; each exits non-zero on failure
python3 test_config.py        # ConfigManager; runs anywhere airjack.py imports
python3 test_wifi_linux.py    # iw-scan parser; hardware-free, runs anywhere

# Rebuild the vendor DB after editing vendor-sources.conf / vendor-custom.txt
./getvendors.py -o oui-vendors.json -v

# Passive scan (Linux monitor-mode iface, or macOS)
sudo ./airdetect.py -i wlan0mon -t 30

# Dependencies (two tiers — see requirements.txt notes)
pip install -r requirements.txt
```

There is no lint config, CI, or test framework. `test_config.py` only covers
`ConfigManager`; it imports the real class from `airjack.py`, so it fails fast on
schema drift but self-skips when pyobjc/CoreWLAN is unavailable.

## Architecture notes that span files

**The system-Python re-exec is load-bearing, not a convenience.** macOS redacts
`CWNetwork.bssid()` for processes without a Location Services entry, and on
macOS 15+ a venv Python inherits the terminal app's (nonexistent) permission. So:
- `airjack` (bash) execs `/usr/bin/python3` on macOS 15+.
- `airjack.py:_ensure_macos_frameworks()` re-execs into a system Python when the
  current interpreter can't import CoreWLAN.
- When BSSIDs still come back redacted, `WiFiCracker._recover_bssids_via_monitor()`
  parses beacons in monitor mode to recover them (`_parse_beacon`,
  `monitor_bssid_scan`). This is why scapy is a real dependency, not just for
  `airdetect.py`.
Do not "simplify" any of this away or add `sudo` to the top-level run — running as
root suppresses the Location prompt entirely.

**Config precedence** (`ConfigManager` in `airjack.py`): `-c` path →
`~/.airjack.conf` → `/etc/airjack.conf`. INI with `[General]`, `[Paths]`,
`[Defaults]` sections. `_apply_config_to_args()` layers file values under CLI args.
If you change the written schema in `create_default_config()`, update
`test_config.py` (it asserts the exact keys) in the same change.

**Capture backend is pluggable**: `airsnare` or `zizzania`, auto-selected
(`--capture-tool`), located via `find_tool_path()` / `get_default_tool_paths()`.
The backend runs as a `sudo` child process group; `_terminate_capture_process()`
kills the whole group on every exit path — preserve that when touching capture
code. `--dry-run` must still walk the entire flow without real tools or a real
handshake file.

**Optional `rich` UI**: deliberately *not* in `requirements.txt`. Every script
degrades to PrettyTable/plain output when `rich` is absent. Keep that fallback
intact; import `rich` behind a guard, never at module top level as a hard dep.

**Platform split**: `airjack.py` runs on macOS (CoreWLAN) and Linux (see below).
`connect.py` is macOS-only (`airport` / `networksetup`). `airdetect.py` is
cross-platform via scapy with an optional CoreWLAN path. Apple Silicon can't
`pcap_inject()`, so deauth (active mode) fails there — passive mode is the
fallback.

**Linux support** (`wifi_linux.py` + `self.is_macos` branches in `airjack.py`):
- **Runs under `sudo`** on Linux (unlike macOS, which must stay unprivileged):
  the scapy backend needs raw 802.11 sockets in-process. `_fix_sudo_home()`
  restores `~` from `SUDO_USER`, or tool-path/config/vendor-DB lookups would hit
  `/root`. Do not remove this.
- **Default capture backend is scapy** (`--capture-tool scapy`), no external
  binary. `zizzania`/`airsnare` remain optional and are selected explicitly.
- **External backends can't use libpcap RFMON on mac80211** drivers (e.g.
  mt7921: "device doesn't support monitor mode"). `capture_network` therefore
  puts the interface into monitor mode + channel via `iw` first and passes `-M`
  (not `-c`), restoring managed mode on teardown. Keep that recipe.
- The network-dict `channel_object` is a plain `int` on Linux; `capture_network`
  already accepts that alongside the macOS CWChannel.

**Vendor DB**: `getvendors.py` merges IEEE CSV, nmap, and Wireshark `manuf`
formats, handling 24/28/36-bit prefixes with longest-prefix lookup. Both
`airjack.py` (`_load_vendor_db`/`_lookup_vendor`) and `airdetect.py` (`get_vendor`)
read the generated `oui-vendors.json`.

## Conventions

- Commit messages in this repo are imperative, one-line, describe behavior change
  (e.g. "Isolate airsnare from the user's rc in passive mode"). Keep docs
  (README, man page `airjack.1`, docstrings) aligned with code in the same commit —
  several past commits exist solely to re-sync drifted docs.
- This is offensive security tooling scoped to authorized testing. Keep the legal
  framing and the "don't run under sudo" guidance intact when editing user-facing
  text.
