
from datetime import datetime, timezone
from itertools import combinations


DEFAULT_WINDOW_SECONDS = 60


def _parse_timestamp(value):
    """Convert an ISO 8601 timestamp into UTC."""

    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc)

    except ValueError:
        return None


def _get_host_key(event):
    """Get a consistent host identifier for correlation."""

    host = event.get("host")

    if not isinstance(host, dict):
        return None

    host_id = host.get("host_id")

    if isinstance(host_id, str) and host_id.strip():
        return ("host_id", host_id)

    hostname = host.get("hostname")

    if isinstance(hostname, str) and hostname.strip():
        return ("hostname", hostname)

    return None


def _get_process_details(event):
    """Extract valid PID and PPID values."""

    process = event.get("process")

    if not isinstance(process, dict):
        return None, None

    pid = process.get("pid")
    ppid = process.get("ppid")

    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
        pid = None

    if isinstance(ppid, bool) or not isinstance(ppid, int) or ppid < 0:
        ppid = None

    return pid, ppid


def _events_are_related(first, second, window_seconds):
    """Check whether two events are related."""

    first_host = _get_host_key(first)
    second_host = _get_host_key(second)

    if first_host is None or first_host != second_host:
        return False

    first_time = _parse_timestamp(first.get("timestamp"))
    second_time = _parse_timestamp(second.get("timestamp"))

    if first_time is None or second_time is None:
        return False

    time_difference = abs(
        (first_time - second_time).total_seconds()
    )

    if time_difference > window_seconds:
        return False

    first_pid, first_ppid = _get_process_details(first)
    second_pid, second_ppid = _get_process_details(second)

    if first_pid is None or second_pid is None:
        return False

    # Same process generated multiple events.
    if first_pid == second_pid:
        return True

    # Direct parent-child process relationship.
    if first_pid == second_ppid:
        return True

    if second_pid == first_ppid:
        return True

    return False


def correlate_events(events, window_seconds=DEFAULT_WINDOW_SECONDS):
    """
    Group related telemetry events.

    Events are correlated using:
    - Host identity
    - Process PID and PPID
    - Timestamp proximity

    Returns a list of event groups.
    Events that cannot be correlated are excluded.
    """

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    if any(not isinstance(event, dict) for event in events):
        raise TypeError("Every event must be a dictionary.")

    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, (int, float))
    ):
        raise TypeError("Window must be a number.")

    if window_seconds < 0 or window_seconds == float("inf"):
        raise ValueError("Window must be a finite non-negative number.")

    if window_seconds != window_seconds:
        raise ValueError("Window cannot be NaN.")

    parent = list(range(len(events)))

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]

        return index

    def union(first, second):
        root_first = find(first)
        root_second = find(second)

        if root_first != root_second:
            parent[root_second] = root_first

    # Connect events that satisfy the correlation rules.
    for first, second in combinations(range(len(events)), 2):
        if _events_are_related(
            events[first],
            events[second],
            window_seconds
        ):
            union(first, second)

    # Build connected event groups.
    groups = {}

    for index, event in enumerate(events):
        root = find(index)
        groups.setdefault(root, []).append(event)

    # Return only groups containing at least two events.
    return [
        group
        for group in groups.values()
        if len(group) >= 2
    ]
