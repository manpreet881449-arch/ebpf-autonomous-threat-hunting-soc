
"""
Process Tree Builder

Builds a process ancestry tree from normalized telemetry events.

The resulting process_tree is ordered from the oldest available
ancestor to the suspicious process.
"""


PROCESS_FIELDS = (
    "pid",
    "ppid",
    "name",
    "executable",
    "cmdline",
    "uid",
    "parent_name",
    "start_time",
)


def _valid_pid(value):
    """Check whether a PID is a valid non-negative integer."""

    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    )


def _get_host_key(event):
    """Extract a consistent host identifier from an event."""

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


def _select_host(events, suspicious_pid, host_id=None, hostname=None):
    """
    Identify the host containing the suspicious process.

    If the same PID exists on multiple hosts, an explicit host
    identifier or hostname is required.
    """

    if host_id is not None and hostname is not None:
        raise ValueError(
            "Provide either host_id or hostname, not both."
        )

    if host_id is not None:
        if not isinstance(host_id, str) or not host_id.strip():
            raise ValueError("host_id must be a non-empty string.")

    if hostname is not None:
        if not isinstance(hostname, str) or not hostname.strip():
            raise ValueError("hostname must be a non-empty string.")

    matching_hosts = set()

    for event in events:

        if not isinstance(event, dict):
            continue

        process = event.get("process")

        if not isinstance(process, dict):
            continue

        if process.get("pid") != suspicious_pid:
            continue

        host = event.get("host")

        if not isinstance(host, dict):
            continue

        if host_id is not None and host.get("host_id") != host_id:
            continue

        if hostname is not None and host.get("hostname") != hostname:
            continue

        event_host = _get_host_key(event)

        if event_host is not None:
            matching_hosts.add(event_host)

    if len(matching_hosts) > 1:
        raise ValueError(
            "Suspicious PID exists on multiple hosts. "
            "Specify a host_id or hostname that uniquely identifies it."
        )

    if not matching_hosts:
        return None

    return next(iter(matching_hosts))


def _build_process_index(events, selected_host):
    """
    Create a process index for one host.

    Each PID maps to one process record. Duplicate events are
    merged, while conflicting parent PIDs are rejected.
    """

    processes = {}

    for event in events:

        if not isinstance(event, dict):
            continue

        if _get_host_key(event) != selected_host:
            continue

        process = event.get("process")

        if not isinstance(process, dict):
            continue

        pid = process.get("pid")

        if not _valid_pid(pid):
            continue

        ppid = process.get("ppid")

        if not _valid_pid(ppid):
            ppid = None

        if pid not in processes:

            processes[pid] = {
                "pid": pid,
                "ppid": ppid,
            }

        else:

            existing_ppid = processes[pid]["ppid"]

            if (
                existing_ppid is not None
                and ppid is not None
                and existing_ppid != ppid
            ):
                raise ValueError(
                    f"Conflicting parent PIDs found for process {pid}."
                )

            if existing_ppid is None and ppid is not None:
                processes[pid]["ppid"] = ppid

        # Preserve available process metadata.
        for field in PROCESS_FIELDS:

            if field in ("pid", "ppid"):
                continue

            value = process.get(field)

            if value is None or value == "":
                continue

            if field not in processes[pid]:
                processes[pid][field] = value

    return processes


def build_process_tree(
    events,
    suspicious_pid,
    host_id=None,
    hostname=None,
):
    """
    Build a root-to-leaf process tree ending at suspicious_pid.

    Args:
        events (list):
            Normalized telemetry event dictionaries.

        suspicious_pid (int):
            PID of the suspicious process.

        host_id (str, optional):
            Host ID used to identify the correct machine.

        hostname (str, optional):
            Hostname used to identify the correct machine.

    Returns:
        list:
            Process dictionaries ordered from the oldest available
            ancestor to the suspicious process.

            Returns an empty list if the suspicious PID is not found.

    Raises:
        TypeError:
            If events or suspicious_pid have invalid types.

        ValueError:
            If host selection is ambiguous, conflicting parent
            information exists, or a circular relationship is found.
    """

    # Validate input events.
    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")

    # Validate suspicious PID.
    if not _valid_pid(suspicious_pid):
        raise TypeError(
            "suspicious_pid must be a non-negative integer."
        )

    # Identify the correct host.
    selected_host = _select_host(
        events,
        suspicious_pid,
        host_id=host_id,
        hostname=hostname,
    )

    if selected_host is None:
        return []

    # Build process records for the selected host.
    processes = _build_process_index(
        events,
        selected_host,
    )

    if suspicious_pid not in processes:
        return []

    # Trace the parent chain backwards.
    tree = []
    visited = set()

    current_pid = suspicious_pid

    while current_pid in processes:

        # Prevent infinite loops caused by circular relationships.
        if current_pid in visited:
            raise ValueError(
                "Circular process ancestry detected."
            )

        visited.add(current_pid)

        current_process = processes[current_pid]

        tree.append(current_process)

        parent_pid = current_process.get("ppid")

        # Stop when the parent is unavailable.
        if parent_pid is None or parent_pid not in processes:
            break

        current_pid = parent_pid

    # Reverse the tree to obtain root-to-leaf ordering.
    tree.reverse()

    return tree
