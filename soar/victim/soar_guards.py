"""Safety checks for the SOAR response agent.

Standard library only, so the checks can be unit tested in CI without Flask
or psutil. Every response action must pass through these functions first.
"""

import ipaddress
import re

LAB_NETWORK = ipaddress.ip_network("172.28.0.0/24")
# Gateway, n8n and the victim itself: these addresses can never be blocked.
PROTECTED_IPS = frozenset(
    ipaddress.ip_address(address)
    for address in ("172.28.0.1", "172.28.0.10", "172.28.0.20")
)
DEFAULT_TTL_MIN = 10
MAX_TTL_MIN = 60

_ALERT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PID = re.compile(r"[0-9]{1,8}")
_APPROVER = re.compile(r"[A-Za-z0-9 ._@-]{1,64}")


class GuardError(Exception):
    """A request was refused. `status` is the HTTP status the agent returns."""

    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def validate_alert_id(value):
    if not isinstance(value, str) or not _ALERT_ID.fullmatch(value):
        raise GuardError(
            "invalid_alert_id",
            "alert_id must be 1-64 characters: letters, digits, _ or -",
        )
    return value


def validate_pid(value):
    """Return the pid as a string, or an empty string when none was given."""
    if value is None or value == "":
        return ""
    text = str(value)
    if not _PID.fullmatch(text):
        raise GuardError("invalid_pid", "pid must be a whole number")
    return text


def require_approver(value):
    """Disruptive actions must name the person who approved them."""
    if not isinstance(value, str) or not _APPROVER.fullmatch(value.strip()):
        raise GuardError(
            "approval_required",
            "approved_by is required for this action",
            status=403,
        )
    return value.strip()


def parse_ipv4(value):
    if not isinstance(value, str):
        raise GuardError("invalid_ip", "ip must be a string")
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise GuardError("invalid_ip", "not a valid IP address")
    if address.version != 4:
        raise GuardError("invalid_ip", "only IPv4 addresses are supported")
    return address


def check_block_target(value):
    """Return the address to block, or raise if it must never be blocked."""
    address = parse_ipv4(value)
    if address in PROTECTED_IPS:
        raise GuardError(
            "protected_ip",
            "this address is protected and can never be blocked",
            status=403,
        )
    if address not in LAB_NETWORK:
        raise GuardError(
            "outside_lab",
            "only addresses inside the lab network can be blocked",
            status=403,
        )
    if address in (LAB_NETWORK.network_address, LAB_NETWORK.broadcast_address):
        raise GuardError("invalid_ip", "network and broadcast addresses cannot be blocked")
    return address


def clamp_ttl(value):
    """Minutes a block lasts: default 10, never more than 60."""
    if value is None or value == "":
        return DEFAULT_TTL_MIN
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        raise GuardError("invalid_ttl", "ttl_min must be a whole number of minutes")
    if minutes < 1:
        raise GuardError("invalid_ttl", "ttl_min must be at least 1")
    return min(minutes, MAX_TTL_MIN)