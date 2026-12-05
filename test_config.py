#!/usr/bin/env python3
"""Tests for the real ConfigManager in airjack.py.

These import the production class directly so a regression in
create_default_config() or load_config() actually fails the suite.
Each test runs in its own temporary directory, so runs never collide
and leave no artifacts behind.
"""

import os
import sys
import tempfile
import configparser
from os.path import exists, join

try:
    from airjack import ConfigManager
except ImportError as exc:
    # airjack.py hard-imports the macOS CoreWLAN/CoreLocation frameworks.
    # Off macOS (or without pyobjc) the tool cannot run anyway, so skipping
    # here is honest rather than a hidden pass.
    print(f"SKIP: cannot import airjack ({exc}); macOS + pyobjc required.")
    sys.exit(0)


def test_create_default_config():
    """create_default_config() writes the expected sections and values."""
    print("Testing create_default_config()...")

    with tempfile.TemporaryDirectory() as tmp:
        config_path = join(tmp, "airjack.conf")

        config_mgr = ConfigManager()
        result = config_mgr.create_default_config(config_path)
        assert result is True, "create_default_config should return True"
        assert exists(config_path), "config file should exist after creation"
        print(f"  OK config file created at {config_path}")

        parser = configparser.ConfigParser()
        parser.read(config_path)

        for section in ("General", "Paths", "Defaults"):
            assert section in parser.sections(), f"missing section: {section}"
        print("  OK sections General/Paths/Defaults present")

        assert parser["General"]["capture_file"] == "capture.pcap"
        assert parser["General"]["hashcat_file"] == "capture.hc22000"
        assert parser["General"]["auth_timeout"] == "60"
        assert parser["General"]["cleanup"] == "false"
        print("  OK [General] values correct")

        # These keys are what the current production code writes. The old
        # hand-copied test checked only hashcat_path/airsnare_path and so
        # silently drifted from the real schema.
        for key in ("hashcat_path", "airsnare_path", "zizzania_path",
                    "capture_tool"):
            assert key in parser["Paths"], f"missing [Paths] key: {key}"
        print("  OK [Paths] keys match production schema")


def test_load_config_roundtrip():
    """load_config() reads back what create_default_config() wrote."""
    print("Testing load_config() round-trip...")

    with tempfile.TemporaryDirectory() as tmp:
        config_path = join(tmp, "airjack.conf")

        assert ConfigManager().create_default_config(config_path) is True

        loaded = ConfigManager().load_config(config_path)
        assert isinstance(loaded, dict) and loaded, "load_config should return a non-empty dict"
        assert loaded["capture_file"] == "capture.pcap"
        assert loaded["auth_timeout"] == "60"
        assert loaded["capture_tool"] in ("airsnare", "zizzania")
        print("  OK load_config returns the written values")


def test_bare_filename_guard():
    """A config path with no directory component must not raise.

    Exercises the deliberate `dirname(config_path) or '.'` guard, since
    os.makedirs("") would otherwise raise FileNotFoundError.
    """
    print("Testing bare-filename guard...")

    with tempfile.TemporaryDirectory() as tmp:
        prev_cwd = os.getcwd()
        os.chdir(tmp)
        try:
            result = ConfigManager().create_default_config("airjack.conf")
            assert result is True, "bare filename should succeed in CWD"
            assert exists(join(tmp, "airjack.conf"))
            print("  OK bare filename handled via CWD fallback")
        finally:
            os.chdir(prev_cwd)


def main():
    print("=" * 60)
    print("ConfigManager Tests (against real airjack.py)")
    print("=" * 60 + "\n")

    tests = [
        test_create_default_config,
        test_load_config_roundtrip,
        test_bare_filename_guard,
    ]

    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
            print()
        except AssertionError as exc:
            failed += 1
            print(f"  FAIL {test.__name__}: {exc}\n")
        except Exception as exc:  # noqa: BLE001 - surface any unexpected error
            failed += 1
            print(f"  ERROR {test.__name__}: {exc}\n")

    print("=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
