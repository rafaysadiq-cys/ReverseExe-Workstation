"""
Unit Tests for ReverseExe Anti-Tamper, Privacy, and Code Integrity
"""

import pytest
from reversex.core.anti_tamper import PrivacyAndSecurityShield


def test_privacy_posture():
    posture = PrivacyAndSecurityShield.get_privacy_posture()
    assert posture["air_gapped_local"] is True
    assert posture["telemetry_disabled"] is True
    assert posture["cloud_egress_allowed"] is False
    assert "Zero Data Exfiltration" in posture["compliance"]


def test_debugger_detection_call():
    # Should execute without crashing across platforms
    is_debugged, msg = PrivacyAndSecurityShield.detect_active_debugger()
    assert isinstance(is_debugged, bool)
    assert isinstance(msg, str)


def test_binary_integrity_check():
    valid, msg = PrivacyAndSecurityShield.verify_binary_integrity()
    assert isinstance(valid, bool)
    assert isinstance(msg, str)
