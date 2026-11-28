"""Public smoke tests for IPsec SA handling."""

from __future__ import annotations

import pytest

from ipsecsa import batch_check, check_replay, check_selector


def _selector(**overrides) -> dict:
    selector = {
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "protocol": 6,
        "sport": 443,
        "dport": 443,
        "mode": "transport",
    }
    selector.update(overrides)
    return selector


def test_port_outside_policy_range_is_rejected() -> None:
    assert check_selector(_selector(sport=80), {"sport": (1024, 65535)}) == [
        "bad-sport"
    ]


def test_wildcard_port_is_rejected() -> None:
    assert check_selector(_selector(dport=None), {"dport": (443, 443)}) == [
        "wildcard-dport"
    ]


def test_stale_sequence_is_rejected() -> None:
    window = {"size": 4, "highest": 100, "seen": [100]}
    accepted, updated = check_replay(90, window)
    assert accepted is False
    assert updated["highest"] == 100
    assert updated["seen"] == [100]


def test_zero_sequence_is_rejected() -> None:
    with pytest.raises(ValueError):
        check_replay(0, {"size": 4, "highest": None, "seen": []})


def test_batch_items_use_their_own_windows() -> None:
    window = {"size": 4, "highest": None, "seen": []}
    results = batch_check([(7, dict(window)), (7, dict(window))])
    assert [accepted for accepted, _ in results] == [True, True]