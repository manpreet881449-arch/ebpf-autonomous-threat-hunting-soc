import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "soar" / "victim"))

import soar_guards as guards  # noqa: E402


def refused(call, *args):
    with pytest.raises(guards.GuardError) as info:
        call(*args)
    return info.value


@pytest.mark.parametrize("value", ["SOC-001", "a", "ALR_0001", "x" * 64])
def test_alert_id_accepts_safe_values(value):
    assert guards.validate_alert_id(value) == value


@pytest.mark.parametrize(
    "value", ["", "../etc", "SOC 001", "SOC-1\n", "x" * 65, None, 12, "a;rm -rf /"]
)
def test_alert_id_rejects_unsafe_values(value):
    assert refused(guards.validate_alert_id, value).code == "invalid_alert_id"


def test_pid_accepts_number_text_and_empty():
    assert guards.validate_pid("11") == "11"
    assert guards.validate_pid(11) == "11"
    assert guards.validate_pid(None) == ""
    assert guards.validate_pid("") == ""


@pytest.mark.parametrize("value", ["abc", "-1", "1.5", "11\n", "123456789", "1;ls"])
def test_pid_rejects_bad_values(value):
    assert refused(guards.validate_pid, value).code == "invalid_pid"


def test_approver_is_required():
    assert guards.require_approver("  analyst-1 ") == "analyst-1"
    for value in (None, "", "   ", 5, "x" * 65, "bad;name"):
        error = refused(guards.require_approver, value)
        assert error.code == "approval_required"
        assert error.status == 403


def test_attacker_address_can_be_blocked():
    assert str(guards.check_block_target("172.28.0.30")) == "172.28.0.30"


@pytest.mark.parametrize("value", ["172.28.0.1", "172.28.0.10", "172.28.0.20"])
def test_protected_addresses_are_refused(value):
    error = refused(guards.check_block_target, value)
    assert error.code == "protected_ip"
    assert error.status == 403


@pytest.mark.parametrize("value", ["8.8.8.8", "127.0.0.1", "192.168.1.10", "172.28.1.5"])
def test_addresses_outside_the_lab_are_refused(value):
    error = refused(guards.check_block_target, value)
    assert error.code == "outside_lab"
    assert error.status == 403


@pytest.mark.parametrize("value", ["172.28.0.0", "172.28.0.255"])
def test_network_and_broadcast_addresses_are_refused(value):
    assert refused(guards.check_block_target, value).code == "invalid_ip"


@pytest.mark.parametrize("value", ["not-an-ip", "", "::1", "172.28.0.300", None, 5])
def test_invalid_addresses_are_refused(value):
    assert refused(guards.check_block_target, value).code == "invalid_ip"


def test_ttl_defaults_clamps_and_validates():
    assert guards.clamp_ttl(None) == 10
    assert guards.clamp_ttl("") == 10
    assert guards.clamp_ttl("15") == 15
    assert guards.clamp_ttl(999) == 60
    for value in (0, -5, "abc"):
        assert refused(guards.clamp_ttl, value).code == "invalid_ttl"