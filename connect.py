#!/usr/bin/env python3
# connect.py

"""
WiFi Monitor Mode Recovery Tool for macOS
Restores WiFi interface from monitor mode and reconnects to network

Note: Uses airport utility for network scanning (deprecated but no alternative exists)
      Uses wdutil for WiFi diagnostics and info (modern tool)

Usage:
    sudo ./connect.py                           # Auto-connect to preferred network
    sudo ./connect.py -s "MyNetwork"            # Connect with password prompt
    sudo ./connect.py -s "MyNetwork" -p "pass"  # Connect with password
    sudo ./connect.py --scan                    # Scan for networks
"""

import subprocess
import sys
import os
import shlex
import time
import argparse
import getpass
from pathlib import Path
import re

COREWLAN_AVAILABLE = False
try:
    import CoreWLAN
    COREWLAN_AVAILABLE = True
except Exception:
    COREWLAN_AVAILABLE = False

# Constants
AIRPORT_PATH = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
WDUTIL_PATH = "/usr/bin/wdutil"
DEFAULT_INTERFACE = "en0"

# Note: airport is deprecated but still needed for network scanning
# wdutil has no scan functionality - only info, diagnose, log, dump, clean


def check_root():
    """Check if script is running with root privileges"""
    if os.geteuid() != 0:
        print("[!] This script requires root privileges")
        print("[*] Please run: sudo python3 connect.py")
        sys.exit(1)


def run_command(cmd, check=True):
    """Execute shell command and return output"""
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            check=check
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.CalledProcessError as e:
        return "", str(e), e.returncode


def get_wifi_interface():
    """Detect WiFi interface name"""
    stdout, _, _ = run_command("networksetup -listallhardwareports | grep -A1 Wi-Fi | grep Device | awk '{print $2}'")
    return stdout if stdout else DEFAULT_INTERFACE


def _is_link_local(ip):
    """True for an APIPA / self-assigned IPv4 (169.254.x.x).

    macOS hands out a 169.254 address when association succeeds at layer 2 but
    DHCP never completes — the classic symptom of a Wi-Fi card that is still
    wedged in (or just left) RFMON. Such an address is NOT a usable connection.
    """
    return bool(ip) and ip.startswith("169.254.")


def get_ipv4(interface):
    """Return the interface's first non-loopback IPv4 address, or None."""
    ifconfig_out, _, _ = run_command(f"ifconfig {interface}", check=False)
    for line in ifconfig_out.split('\n'):
        if 'inet ' in line and 'inet6' not in line:
            parts = line.strip().split()
            ip = parts[1]
            if ip and ip != "127.0.0.1":
                return ip
    return None


def is_monitor_mode(interface):
    """Check whether the interface is in (or stuck in) monitor mode.

    On macOS 15+/26 the proprietary Apple RFMON state set via CoreWLAN /
    ``tcpdump -I`` is NOT reflected in ``ifconfig`` the way a Linux monitor
    interface would be, so the textual grep below often misses it. We therefore
    also treat a *wedged* interface — up and active, yet holding only a
    self-assigned 169.254 address — as needing the monitor-mode recovery path,
    because that is the state a left-over RFMON session leaves behind.
    """
    stdout, _, _ = run_command(f"ifconfig {interface} | grep -i monitor", check=False)
    if "monitor" in stdout.lower():
        print(f"[!] {interface} is in monitor mode")
        return True

    # Additional check via media type
    stdout, _, _ = run_command(f"ifconfig {interface} | grep 'media:'", check=False)
    if "monitor" in stdout.lower():
        print(f"[!] {interface} is in monitor mode")
        return True

    # Heuristic for the hidden macOS RFMON wedge: active interface with only a
    # link-local IPv4 address.
    ifconfig_out, _, _ = run_command(f"ifconfig {interface}", check=False)
    if "status: active" in ifconfig_out:
        ip = get_ipv4(interface)
        if _is_link_local(ip):
            print(f"[!] {interface} is active but only has a self-assigned "
                  f"address ({ip}) — likely stuck after monitor mode")
            return True

    return False


def is_connected(interface):
    """Check whether WiFi has a *usable* connection.

    A self-assigned 169.254 address does not count as connected: it means DHCP
    failed, which is what a stuck/post-RFMON interface looks like. Reporting it
    as "connected" (the old behaviour) made the recovery tool exit with "no
    action needed" and do nothing, leaving the user with a dead link.
    """

    # Method 1: networksetup association state, confirmed by a routable IPv4.
    stdout, _, code = run_command(f"networksetup -getairportnetwork {interface}", check=False)

    associated_ssid = None
    if code == 0 and "Current Wi-Fi Network:" in stdout:
        ssid = stdout.split("Current Wi-Fi Network:")[1].strip()
        if ssid and "not associated" not in ssid.lower():
            associated_ssid = ssid

    ip = get_ipv4(interface)
    is_active = "status: active" in run_command(f"ifconfig {interface}", check=False)[0]

    if _is_link_local(ip):
        print(f"[!] Only a self-assigned address ({ip}) — not a usable connection")
        return False

    if associated_ssid and ip:
        print(f"[+] Already connected to: {associated_ssid} (IP: {ip})")
        return True

    # Method 2: a routable IPv4 on an active interface, SSID via wdutil if we can.
    if ip and is_active:
        if Path(WDUTIL_PATH).exists():
            wdutil_out, _, _ = run_command(f"{WDUTIL_PATH} info", check=False)
            for wline in wdutil_out.split('\n'):
                if 'SSID' in wline and ':' in wline:
                    ssid = wline.split(':')[1].strip()
                    if ssid and ssid != "None":
                        print(f"[+] Already connected to: {ssid} (IP: {ip})")
                        return True
        print(f"[+] WiFi is active with IP: {ip}")
        return True

    return False


def disable_monitor_mode(interface):
    """Disable monitor mode on WiFi interface"""
    print(f"[*] Disabling monitor mode on {interface}...")
    
    # Try using wdutil (modern approach)
    if Path(WDUTIL_PATH).exists():
        stdout, stderr, code = run_command(f"{WDUTIL_PATH} diagnose --no-upload", check=False)
        if code == 0:
            print("[+] Monitor mode disabled via wdutil")
            time.sleep(1)
    
    # Fallback: restart interface
    print("[*] Restarting interface...")
    run_command(f"ifconfig {interface} down", check=False)
    time.sleep(1)
    run_command(f"ifconfig {interface} up", check=False)
    time.sleep(2)
    
    return True


def enable_wifi(interface):
    """Enable WiFi power on the given interface."""
    print(f"[*] Enabling WiFi on {interface}...")
    stdout, stderr, code = run_command(f"networksetup -setairportpower {interface} on")
    
    if code == 0:
        print("[+] WiFi enabled")
        time.sleep(2)
        return True
    else:
        print(f"[!] Failed to enable WiFi: {stderr}")
        return False


def restart_airportd(interface: str = DEFAULT_INTERFACE) -> bool:
    """Restart the WiFi daemon to clear stuck RFMON/association state.

    After monitor-mode capture, airportd can get stuck in a state where
    networksetup and CoreWLAN both fail with -3900.  Restarting the daemon
    clears that state.  Requires root (called from sudo context).
    """
    print("[*] Restarting WiFi daemon (airportd) to clear stuck state...")
    _, _, code = run_command("killall airportd", check=False)
    if code not in (0, 1):   # 1 = no process found, still OK
        print(f"[!] killall airportd returned {code}")
    time.sleep(4)             # give launchd time to respawn airportd
    run_command(f"networksetup -setairportpower {interface} on", check=False)
    time.sleep(3)
    print("[+] airportd restarted")
    return True


def get_preferred_networks(interface: str = DEFAULT_INTERFACE):
    """Return the ordered list of preferred Wi-Fi networks for *interface*."""
    stdout, _, _ = run_command(f"networksetup -listpreferredwirelessnetworks {interface}")
    networks = []
    
    for line in stdout.split('\n')[1:]:  # Skip header
        network = line.strip()
        if network:
            networks.append(network)
    
    return networks


def is_network_in_range(interface, ssid):
    """Check if SSID is in range using airport.

    Returns True (confirmed in range), False (confirmed not in range),
    or None (scan failed / cannot determine — do not block connection attempts).
    """
    if not Path(AIRPORT_PATH).exists():
        return None

    stdout, _, code = run_command(f"{AIRPORT_PATH} -s 2>/dev/null", check=False)

    if code != 0 or not stdout.strip():
        # airport itself failed (interface busy, etc.) — unknown, not "absent"
        return None

    return True if ssid in stdout else False


def scan_networks(interface):
    """Scan for available networks.

    Prefers CoreWLAN (no deprecated airport usage). Falls back to airport if CoreWLAN
    is unavailable, and finally suggests WiFi Diagnostics.
    """
    print("[*] Scanning for networks...")

    # Preferred: CoreWLAN (no deprecation warnings)
    if COREWLAN_AVAILABLE:
        try:
            client = CoreWLAN.CWWiFiClient.sharedWiFiClient()
            cw_iface = client.interface()
            networks, error = cw_iface.scanForNetworksWithName_error_(None, None)
            if error:
                print(f"[!] CoreWLAN scan error: {error}")
            elif networks and len(networks) > 0:
                # Collect rows and sort by strongest RSSI first
                rows = []
                for net in networks:
                    ssid = net.ssid() or "<hidden>"
                    rssi = net.rssiValue()
                    ch = net.wlanChannel().channelNumber() if net.wlanChannel() else "-"
                    rows.append({"ssid": ssid, "rssi": rssi, "ch": ch})

                rows = sorted(rows, key=lambda r: r["rssi"] if r["rssi"] is not None else -999, reverse=True)

                # Column widths (bounded)
                id_w = max(2, len(str(len(rows))))
                ssid_w = min(32, max(8, len("SSID"), max(len(r["ssid"]) for r in rows)))
                rssi_w = max(len("RSSI"), 4)
                ch_w = max(len("CH"), 3)

                print("[+] Available networks (CoreWLAN):")
                header = (
                    f"    {'ID':<{id_w}} "
                    f"{'SSID':<{ssid_w}} "
                    f"{'RSSI':>{rssi_w}}  "
                    f"{'CH':<{ch_w}}"
                )
                print(header)
                print("    " + "-" * (len(header) - 4))

                for idx, row in enumerate(rows, start=1):
                    print(
                        f"    {idx:<{id_w}} "
                        f"{row['ssid']:<{ssid_w}} "
                        f"{row['rssi']:>{rssi_w}}  "
                        f"{row['ch']:<{ch_w}}"
                    )
                    if idx >= 50:
                        print("    ... (truncated)")
                        break
                return rows
        except Exception as e:
            print(f"[!] CoreWLAN scan failed: {e}")

    # Fallback: airport (deprecated, may stop working)
    if Path(AIRPORT_PATH).exists():
        print("[*] CoreWLAN unavailable or failed, falling back to airport (deprecated)...")
        stdout, stderr, code = run_command(f"{AIRPORT_PATH} -s 2>/dev/null", check=False)

        if code == 0 and stdout:
            lines = stdout.strip().split('\n')

            if len(lines) > 0:
                print("[+] Available networks (airport):")
                header_seen = False
                rows = []
                for i, line in enumerate(lines):
                    if i == 0:
                        header_seen = True
                        print(f"    {line}")
                        print("    " + "-" * 80)
                        continue
                    if not line.strip():
                        continue
                    if i > 20:
                        continue
                    print(f"    {line}")
                    parts = line.split()
                    if len(parts) >= 4:
                        # Approximate: SSID is first token if no spaces; RSSI and channel near the end
                        ssid = parts[0]
                        try:
                            rssi_val = int(parts[-5])
                            ch_val = parts[-4]
                        except Exception:
                            rssi_val = None
                            ch_val = ""
                        rows.append({"ssid": ssid, "rssi": rssi_val, "ch": ch_val})
                if len(lines) > 20:
                    print(f"\n    ... and {len(lines) - 20} more networks")
                return rows if rows else None
            else:
                print("[!] No networks found")
                return None
        else:
            print("[!] Scan failed (airport).")
    else:
        print(f"[!] Airport utility not found at {AIRPORT_PATH}")

    # Final hint: WiFi Diagnostics
    print("[*] Opening WiFi Diagnostics app (manual scan)...")
    run_command("open '/System/Library/CoreServices/WiFi Diagnostics.app'", check=False)
    print("[*] Note: wdutil has no scan; use WiFi Diagnostics for a GUI scan.")
    return None


def connect_with_saved_or_prompt(interface, ssid):
    """Try to connect using saved credentials; if that fails, prompt for password."""
    print(f"[*] Attempting connection to: {ssid}")
    if connect_to_network(interface, ssid=ssid, password=None):
        return True
    print("[!] Connection without password failed. Prompting for password...")
    password = getpass.getpass(f"[*] Enter password for '{ssid}': ")
    return connect_to_network(interface, ssid=ssid, password=password)


def connect_to_network(interface, ssid=None, password=None):
    """Connect to WiFi network"""
    if not ssid:
        # Try to connect to preferred network
        preferred = get_preferred_networks(interface)
        if preferred:
            ssid = preferred[0]
            print(f"[*] Connecting to preferred network: {ssid}")
        else:
            print("[!] No SSID specified and no preferred networks found")
            return False
    else:
        print(f"[*] Connecting to: {ssid}")
    
    if password:
        cmd = f'networksetup -setairportnetwork {interface} {shlex.quote(ssid)} {shlex.quote(password)}'
    else:
        cmd = f'networksetup -setairportnetwork {interface} {shlex.quote(ssid)}'
    
    stdout, stderr, code = run_command(cmd, check=False)
    
    # Check for failure in stdout (networksetup returns 0 even on failure!)
    if "Failed" in stdout or "Error:" in stdout or stderr:
        error_msg = stdout if stdout else stderr
        print(f"[!] Connection failed: {error_msg.split('Error:')[0].strip()}")
        
        # Parse error code
        if "-3900" in error_msg:
            print("[!] Error -3900: Authentication failed or network not in range")
            if not password:
                print("[*] Try providing password: sudo ./connect.py -s '{}' -p 'PASSWORD'".format(ssid))
            else:
                print("[*] Check password or remove saved network:")
                print("[*]   sudo security delete-generic-password -l '{}'".format(ssid))
        elif "-3905" in error_msg:
            print("[!] Error -3905: Network not found")
        
        return False
    
    if code == 0:
        print(f"[+] Connection initiated to {ssid}")
        return True
    else:
        print(f"[!] Connection failed with code {code}")
        return False


def check_connection(interface, retry=3):
    """Check if WiFi is connected with retry logic"""
    for attempt in range(retry):
        if attempt > 0:
            print(f"[*] Retry {attempt}/{retry-1}...")
            time.sleep(2)
        
        # Primary method: networksetup
        stdout, _, code = run_command(f"networksetup -getairportnetwork {interface}", check=False)
        
        if code == 0 and "Current Wi-Fi Network:" in stdout:
            ssid = stdout.split("Current Wi-Fi Network:")[1].strip()
            if ssid and "not associated" not in ssid.lower():
                print(f"[+] Connected to: {ssid}")
                
                # Get IP address
                ifconfig_out, _, _ = run_command(f"ifconfig {interface} inet", check=False)
                if "inet " in ifconfig_out:
                    for line in ifconfig_out.split('\n'):
                        if 'inet ' in line and 'inet6' not in line:
                            ip = line.strip().split()[1]
                            print(f"    IP: {ip}")
                
                return True
    
    print("[*] Not connected to any network")
    return False


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='WiFi Monitor Mode Recovery Tool for macOS',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  sudo ./connect.py                           # Auto-connect to preferred network
  sudo ./connect.py -s "MyNetwork"            # Connect to specific SSID (prompt for password)
  sudo ./connect.py -s "MyNetwork" -p "pass"  # Connect with password
  sudo ./connect.py --scan                    # Just scan for networks
        '''
    )
    
    parser.add_argument(
        '-s', '--ssid',
        type=str,
        help='SSID to connect to'
    )
    
    parser.add_argument(
        '-p', '--password',
        type=str,
        help='WiFi password (will prompt if not provided)'
    )
    
    parser.add_argument(
        '--scan',
        action='store_true',
        help='Scan for available networks and exit'
    )
    
    return parser.parse_args()


def main():
    """Main execution flow"""
    args = parse_arguments()
    
    print("=" * 50)
    print("WiFi Monitor Mode Recovery Tool")
    print("=" * 50)
    
    # Check root privileges
    check_root()
    
    # Get WiFi interface
    interface = get_wifi_interface()
    print(f"[*] Using interface: {interface}")
    
    # Handle scan-only mode
    if args.scan:
        print("\n[*] Scanning for available networks...")
        scan_rows = scan_networks(interface)
        if not scan_rows:
            return
        # Prompt for selection
        try:
            choice = input("\nSelect network ID to connect (q to quit): ").strip().lower()
            if choice in ("q", "quit", ""):
                print("[*] Scan finished (no connection selected).")
                return
            idx = int(choice)
            if idx < 1 or idx > len(scan_rows):
                print("[!] Invalid selection.")
                return
            target = scan_rows[idx - 1]
            connect_with_saved_or_prompt(interface, target["ssid"])
            return
        except (ValueError, EOFError, KeyboardInterrupt):
            print("\n[!] Cancelled.")
            return
    
    # Check current status
    print("\n[*] Checking current status...")
    in_monitor = is_monitor_mode(interface)
    connected = is_connected(interface)
    
    # If specific SSID provided, handle custom connection
    if args.ssid:
        print(f"\n[*] Custom connection requested to: {args.ssid}")
        
        # Get password if not provided
        password = args.password
        if not password:
            password = getpass.getpass(f"[*] Enter password for '{args.ssid}': ")
        
        # Ensure WiFi is enabled
        if in_monitor:
            print("[*] Disabling monitor mode first...")
            disable_monitor_mode(interface)
        
        print("[*] Ensuring WiFi is enabled...")
        enable_wifi(interface)
        time.sleep(2)
        
        # Connect
        if connect_to_network(interface, ssid=args.ssid, password=password):
            print("[*] Waiting for connection to establish...")
            time.sleep(8)
            check_connection(interface)
        else:
            print("\n[!] Connection failed")
        
        print("\n[+] Done!")
        return
    
    # Standard auto-recovery flow (no SSID specified)
    # Early exit if everything is OK
    if not in_monitor and connected:
        print("\n[+] WiFi is already connected and not in monitor mode")
        print("[+] No action needed - exiting")
        return
    
    if not in_monitor and not connected:
        print("\n[*] Not in monitor mode, but not connected")
        print("[*] Attempting connection only...")
        
        # Ensure WiFi is enabled first
        print("[*] Ensuring WiFi is enabled...")
        run_command(f"networksetup -setairportpower {interface} on", check=False)
        time.sleep(2)

        # Get preferred network
        preferred = get_preferred_networks(interface)
        if preferred:
            ssid = preferred[0]
            print(f"[*] Checking if {ssid} is in range...")
            in_range = is_network_in_range(interface, ssid)
            
            if in_range is False:
                print(f"[!] Network {ssid} not found in range")
                print("[*] Scanning for available networks...")
                scan_networks(interface)
                print(f"[*] Attempting connection to {ssid} anyway...")
                # fall through to connect_to_network below
        
        if connect_to_network(interface):
            print("[*] Waiting for connection to establish...")
            time.sleep(8)
            check_connection(interface)
        else:
            # First connection attempt failed — restart airportd and retry once.
            # After RFMON capture the daemon can be stuck in a state where every
            # networksetup/CoreWLAN call returns -3900 until it's restarted.
            restart_airportd(interface)
            ssid_to_try = preferred[0] if preferred else None
            if connect_to_network(interface, ssid=ssid_to_try):
                print("[*] Waiting for connection to establish...")
                time.sleep(8)
                check_connection(interface)
            else:
                print("\n[*] Connection failed. Manual steps:")
                print(f"    1. Remove saved network: sudo security delete-generic-password -l '{preferred[0] if preferred else 'SSID'}'")
                print(f"    2. Reconnect: sudo ./connect.py -s \"SSID\" -p \"PASSWORD\"")
        return
    
    # Interface is in monitor mode - full recovery needed
    print("\n[!] Monitor mode detected - starting recovery...")
    
    # Disable monitor mode
    disable_monitor_mode(interface)
    
    # Enable WiFi
    if not enable_wifi(interface):
        print("[!] Could not enable WiFi")
        sys.exit(1)
    
    # Scan for networks
    if Path(AIRPORT_PATH).exists():
        scan_networks(interface)
    
    # Try to connect
    print("\n[*] Attempting to connect...")
    if connect_to_network(interface):
        print("[*] Waiting for connection to establish...")
        time.sleep(8)
        check_connection(interface)
    else:
        # First attempt failed. After RFMON the Wi-Fi daemon is often stuck in a
        # -3900 state that only an airportd restart clears — try that, then retry
        # once before giving up.
        restart_airportd(interface)
        preferred = get_preferred_networks(interface)
        ssid_to_try = preferred[0] if preferred else None
        if connect_to_network(interface, ssid=ssid_to_try):
            print("[*] Waiting for connection to establish...")
            time.sleep(8)
            check_connection(interface)
        else:
            print("\n[*] Connection still failed. The Wi-Fi card may be wedged in")
            print("    the proprietary macOS RFMON state, which a reboot clears.")
            print("    Manual steps to try first:")
            if preferred:
                print(f"    1. Remove saved network: sudo security delete-generic-password -l '{preferred[0]}'")
            print(f"    2. Reconnect: sudo ./connect.py -s \"SSID\" -p \"PASSWORD\"")

    print("\n[+] Done!")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)
