
import pytest

from detection_engine.process_tree_builder import build_process_tree


def make_event(pid, ppid, name, host_id="host-1", hostname="linux-host"):
    return {
        "event_id": f"event-{pid}",
        "timestamp": "2026-11-20T10:00:00Z",
        "event_type": "process_execution",
        "source": "test",
        "host": {
            "hostname": hostname,
            "host_id": host_id,
        },
        "process": {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "executable": f"/usr/bin/{name}",
        },
    }


def test_build_simple_parent_child_tree():
    events = [
        make_event(100, 1, "bash"),
        make_event(200, 100, "python"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert [process["pid"] for process in tree] == [100, 200]


def test_build_multi_level_process_tree():
    events = [
        make_event(1, 0, "systemd"),
        make_event(100, 1, "bash"),
        make_event(200, 100, "python"),
        make_event(300, 200, "suspicious"),
    ]

    tree = build_process_tree(events, suspicious_pid=300)

    assert [process["pid"] for process in tree] == [1, 100, 200, 300]


def test_suspicious_process_is_last_item():
    events = [
        make_event(1, 0, "systemd"),
        make_event(100, 1, "bash"),
        make_event(200, 100, "malware"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert tree[-1]["pid"] == 200


def test_missing_parent_returns_available_ancestry():
    events = [
        make_event(200, 100, "python"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert len(tree) == 1
    assert tree[0]["pid"] == 200


def test_event_without_process_is_ignored():
    events = [
        {
            "host": {"host_id": "host-1"},
            "process": None,
        },
        make_event(100, 1, "bash"),
        make_event(200, 100, "python"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert [process["pid"] for process in tree] == [100, 200]


def test_invalid_pid_values_are_ignored():
    events = [
        make_event(True, 1, "invalid"),
        make_event(100, 1, "bash"),
        make_event(200, 100, "python"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert [process["pid"] for process in tree] == [100, 200]


def test_processes_from_different_hosts_are_not_combined():
    events = [
        make_event(100, 1, "bash", host_id="host-1"),
        make_event(200, 100, "python", host_id="host-2"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert [process["pid"] for process in tree] == [200]


def test_duplicate_process_events_do_not_duplicate_nodes():
    events = [
        make_event(100, 1, "bash"),
        make_event(100, 1, "bash"),
        make_event(200, 100, "python"),
    ]

    tree = build_process_tree(events, suspicious_pid=200)

    assert [process["pid"] for process in tree] == [100, 200]


def test_circular_process_relationship_is_rejected():
    events = [
        make_event(100, 200, "bash"),
        make_event(200, 100, "python"),
    ]

    with pytest.raises(ValueError, match="Circular"):
        build_process_tree(events, suspicious_pid=200)


def test_missing_suspicious_pid_returns_empty_tree():
    events = [
        make_event(100, 1, "bash"),
    ]

    tree = build_process_tree(events, suspicious_pid=999)

    assert tree == []


def test_same_pid_on_multiple_hosts_requires_host_identifier():
    events = [
        make_event(100, 1, "bash", host_id="host-1"),
        make_event(100, 1, "bash", host_id="host-2"),
    ]

    with pytest.raises(ValueError, match="multiple hosts"):
        build_process_tree(events, suspicious_pid=100)


def test_host_id_selects_correct_process():
    events = [
        make_event(100, 1, "bash", host_id="host-1"),
        make_event(100, 1, "zsh", host_id="host-2"),
    ]

    tree = build_process_tree(
        events,
        suspicious_pid=100,
        host_id="host-2",
    )

    assert len(tree) == 1
    assert tree[0]["name"] == "zsh"


def test_hostname_can_select_event_that_also_has_host_id():
    events = [
        make_event(100, 1, "bash", host_id="host-1", hostname="server-a"),
    ]

    tree = build_process_tree(
        events,
        suspicious_pid=100,
        hostname="server-a",
    )

    assert [process["pid"] for process in tree] == [100]


def test_conflicting_parent_pids_are_rejected():
    events = [
        make_event(100, 1, "bash"),
        make_event(100, 2, "bash"),
    ]

    with pytest.raises(ValueError, match="Conflicting parent PIDs"):
        build_process_tree(events, suspicious_pid=100)


def test_invalid_suspicious_pid_is_rejected():
    events = [make_event(100, 1, "bash")]

    with pytest.raises(TypeError):
        build_process_tree(events, suspicious_pid=True)


def test_non_list_events_are_rejected():
    with pytest.raises(TypeError):
        build_process_tree({}, suspicious_pid=100)
