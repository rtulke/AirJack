#!/usr/bin/env python3
"""Tests for the pure `iw scan` parser in wifi_linux.py.

parse_scan() is static and hardware-free, so these run anywhere (including
macOS / CI). Each fixture is a trimmed-but-real `iw dev <if> scan` block that
exercises one classification path.
"""

import sys

try:
    from wifi_linux import LinuxWiFi, _freq_to_channel
except ImportError as exc:  # pragma: no cover
    print(f"SKIP: cannot import wifi_linux ({exc})")
    sys.exit(0)


# WPA2-PSK only (no SAE) on 2.4 GHz, channel from DS Parameter set.
WPA2_PSK = """\
BSS 68:67:c7:1c:ab:32(on wlan0)
	freq: 2437.0
	signal: -62.00 dBm
	SSID: HomeNet
	DS Parameter set: channel 6
	capability: ESS Privacy ShortSlotTime (0x0411)
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK
"""

# WPA2/WPA3 transition (PSK + SAE) -> is_wpa3 True.
WPA2_WPA3 = """\
BSS a0:b5:49:cf:1c:68(on wlan0)
	freq: 2412.0
	signal: -42.00 dBm
	SSID: mixednet
	DS Parameter set: channel 1
	capability: ESS Privacy (0x0411)
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK SAE
"""

# WPA3-only (SAE, no PSK).
WPA3_ONLY = """\
BSS aa:bb:cc:dd:ee:ff(on wlan0)
	freq: 5500.0
	signal: -55.00 dBm
	SSID: secure6
	DS Parameter set: channel 100
	capability: ESS Privacy (0x0411)
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: SAE
"""

# Enterprise (802.1X / EAP).
ENTERPRISE = """\
BSS 11:22:33:44:55:66(on wlan0)
	freq: 5180.0
	signal: -60.00 dBm
	SSID: corp
	capability: ESS Privacy (0x0411)
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: 802.1X
"""

# Legacy WPA1 (vendor WPA IE, no RSN).
WPA1 = """\
BSS 99:88:77:66:55:44(on wlan0)
	freq: 2462.0
	signal: -70.00 dBm
	SSID: oldrouter
	DS Parameter set: channel 11
	capability: ESS Privacy (0x0411)
	WPA:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: TKIP
		 * Authentication suites: PSK
"""

# Open network: no RSN/WPA, no Privacy bit.
OPEN = """\
BSS 00:11:22:33:44:55(on wlan0)
	freq: 2412.0
	signal: -40.00 dBm
	SSID: FreeWiFi
	DS Parameter set: channel 1
	capability: ESS ShortSlotTime (0x0401)
"""

# WEP: Privacy bit set, but no RSN/WPA block.
WEP = """\
BSS 62:45:b6:2c:6c:22(on wlan0)
	freq: 5805.0
	signal: -56.00 dBm
	SSID: antique
	capability: ESS Privacy (0x0411)
"""

# Hidden SSID (empty SSID line) -> "<hidden>".
HIDDEN = """\
BSS 04:17:b6:89:40:2f(on wlan0)
	freq: 2437.0
	signal: -80.00 dBm
	SSID:
	DS Parameter set: channel 6
	capability: ESS Privacy (0x0411)
	RSN:	 * Version: 1
		 * Authentication suites: PSK
"""

# No DS Parameter set: channel must fall back to freq.
NO_DS_CHANNEL = """\
BSS de:ad:be:ef:00:01(on wlan0)
	freq: 5240.0
	signal: -50.00 dBm
	SSID: freqonly
	capability: ESS Privacy (0x0411)
	RSN:	 * Version: 1
		 * Authentication suites: SAE
"""


def _one(fixture):
    nets = LinuxWiFi.parse_scan(fixture)
    assert len(nets) == 1, f"expected 1 network, got {len(nets)}"
    return nets[0]


def test_wpa2_psk():
    n = _one(WPA2_PSK)
    assert n["bssid"] == "68:67:c7:1c:ab:32"
    assert n["ssid"] == "HomeNet"
    assert n["rssi"] == -62
    assert n["channel_number"] == 6
    assert n["channel_object"] == 6            # plain int for capture_network()
    assert n["security"] == "WPA2-PSK"
    assert n["is_wpa3"] is False
    print("  OK WPA2-PSK")


def test_wpa2_wpa3_transition():
    n = _one(WPA2_WPA3)
    assert n["security"] == "WPA2/WPA3-PSK"
    assert n["is_wpa3"] is True
    print("  OK WPA2/WPA3 transition -> is_wpa3")


def test_wpa3_only():
    n = _one(WPA3_ONLY)
    assert n["security"] == "WPA3-SAE"
    assert n["is_wpa3"] is True
    assert n["channel_number"] == 100
    print("  OK WPA3-SAE (5 GHz)")


def test_enterprise():
    n = _one(ENTERPRISE)
    assert n["security"] == "WPA2-Enterprise"
    assert n["is_wpa3"] is False
    print("  OK WPA2-Enterprise (802.1X)")


def test_wpa1():
    n = _one(WPA1)
    assert n["security"] == "WPA"
    assert n["is_wpa3"] is False
    print("  OK legacy WPA1")


def test_open():
    n = _one(OPEN)
    assert n["security"] == "Open"
    assert n["is_wpa3"] is False
    print("  OK Open")


def test_wep():
    # Privacy bit without RSN/WPA -> uncertain ("WEP?"): could be real WEP or
    # an AP whose RSN IE was absent from the captured frame.
    n = _one(WEP)
    assert n["security"] == "WEP?"
    assert n["is_wpa3"] is False
    print("  OK WEP? (Privacy, no RSN/WPA — flagged uncertain)")


def test_hidden():
    n = _one(HIDDEN)
    assert n["ssid"] == "<hidden>"
    assert n["bssid"] == "04:17:b6:89:40:2f"
    print("  OK hidden SSID")


def test_channel_from_freq():
    n = _one(NO_DS_CHANNEL)
    assert n["channel_number"] == 48, f"freq 5240 -> ch 48, got {n['channel_number']}"
    print("  OK channel fallback from freq")


def test_freq_helper():
    assert _freq_to_channel(2412) == 1
    assert _freq_to_channel(2484) == 14
    assert _freq_to_channel(5180) == 36
    assert _freq_to_channel(5955) == 1       # 6 GHz ch 1
    assert _freq_to_channel(0) is None
    print("  OK _freq_to_channel")


def test_multiple_entries_isolated():
    # Two back-to-back entries: the first's RSN block must not leak into the
    # second (which is Open). This guards the block-context reset.
    nets = LinuxWiFi.parse_scan(WPA3_ONLY + OPEN)
    assert len(nets) == 2
    assert nets[0]["security"] == "WPA3-SAE"
    assert nets[1]["security"] == "Open"
    assert nets[1]["is_wpa3"] is False
    print("  OK block context does not leak between entries")


def main():
    print("=" * 60)
    print("wifi_linux.parse_scan() tests")
    print("=" * 60 + "\n")
    tests = [
        test_wpa2_psk, test_wpa2_wpa3_transition, test_wpa3_only,
        test_enterprise, test_wpa1, test_open, test_wep, test_hidden,
        test_channel_from_freq, test_freq_helper,
        test_multiple_entries_isolated,
    ]
    passed = failed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except AssertionError as exc:
            failed += 1
            print(f"  FAIL {t.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"  ERROR {t.__name__}: {exc}")
    print("\n" + "=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
