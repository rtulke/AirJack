#!/usr/bin/env python3
"""
Test config manager without requiring CoreWLAN/CoreLocation
"""

import sys
import os
import configparser
from os.path import expanduser, join, exists, dirname

class ConfigManager:
    """Manages configuration file operations."""

    DEFAULT_USER_CONFIG = "~/.airjack.conf"
    DEFAULT_SYSTEM_CONFIG = "/etc/airjack.conf"

    def __init__(self):
        """Initialize the config manager."""
        self.config = configparser.ConfigParser()

    def create_default_config(self, config_path: str) -> bool:
        """Create a default configuration file."""
        config_path = os.path.expanduser(config_path)

        # Create default config
        self.config["General"] = {
            "capture_file": "capture.pcap",
            "hashcat_file": "capture.hc22000",
            "auth_timeout": "60",
            "cleanup": "false",
        }

        self.config["Paths"] = {
            "hashcat_path": join(expanduser('~'), 'hashcat', 'hashcat'),
            "airsnare_path": join(expanduser('~'), 'airsnare', 'src', 'airsnare'),
        }

        self.config["Defaults"] = {
            "interface": "",
            "deauth": "false",
            "optimize": "false",
            "verbose": "false",
        }

        # Ensure directory exists
        os.makedirs(dirname(config_path), exist_ok=True)

        # Write config
        try:
            with open(config_path, 'w') as configfile:
                self.config.write(configfile)
            return True
        except Exception as e:
            print(f"Error creating config file: {e}")
            return False


def test_config_creation():
    """Test config file creation"""
    print("Testing config file creation...")

    # Create a test config in /tmp
    test_config_path = "/tmp/test_airjack.conf"

    # Remove if exists
    if exists(test_config_path):
        os.remove(test_config_path)

    # Create config
    config_mgr = ConfigManager()
    result = config_mgr.create_default_config(test_config_path)

    if not result:
        print("  ✗ Failed to create config file")
        return False

    print(f"  ✓ Config file created at: {test_config_path}")

    # Verify it exists
    if not exists(test_config_path):
        print("  ✗ Config file doesn't exist after creation")
        return False

    print("  ✓ Config file exists")

    # Read and verify contents
    parser = configparser.ConfigParser()
    parser.read(test_config_path)

    # Check sections
    expected_sections = ['General', 'Paths', 'Defaults']
    for section in expected_sections:
        if section not in parser.sections():
            print(f"  ✗ Missing section: {section}")
            return False
        print(f"  ✓ Section '{section}' exists")

    # Check some specific values
    if parser['General']['capture_file'] != 'capture.pcap':
        print("  ✗ Wrong capture_file value")
        return False

    if parser['General']['auth_timeout'] != '60':
        print("  ✗ Wrong auth_timeout value")
        return False

    print("  ✓ Config values are correct")

    # Cleanup
    os.remove(test_config_path)
    print("  ✓ Test cleanup complete\n")

    return True


if __name__ == "__main__":
    print("=" * 60)
    print("Config Manager Tests")
    print("=" * 60 + "\n")

    if test_config_creation():
        print("All config tests passed!")
        sys.exit(0)
    else:
        print("Config tests failed!")
        sys.exit(1)
