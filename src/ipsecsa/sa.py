"""IPsec security association selectors and anti-replay windows.

An SA must only be installed when its selector fits the negotiated policy, its
replay window must slide and evict old entries, and replay state must never be
shared between independent checks.
"""

from __future__ import annotations

import ipaddress

SEQUENCE_MAX = 0xFFFFFFFF
PORT_MAX = 0xFFFF
WINDOW_MAX = 1024
DEFAULT_WINDOW_SIZE = 64
SA_PROTOCOLS = ("esp", "ah")
SA_MODES = ("tunnel", "transport")
REQUIRED_SA_FIELDS = ("spi", "src", "dst", "protocol", "mode")


def _in_prefixes(address, prefixes):
    try:
        candidate = ipaddress.ip_address(str(address))
    except ValueError:
        return False
    for prefix in prefixes:
        try:
            network = ipaddress.ip_network(str(prefix), strict=False)
        except ValueError:
            continue
        if candidate in network:
            return True
    return False


def parse_sa(sa):
    """Validate and normalize one security association dictionary."""
    if not isinstance(sa, dict):
        raise ValueError("invalid sa")
    for name in REQUIRED_SA_FIELDS:
        if name not in sa:
            raise ValueError("missing field: %s" % name)
    spi = sa["spi"]
    if (
        not isinstance(spi, int)
        or isinstance(spi, bool)
        or not 1 <= spi <= SEQUENCE_MAX
    ):
        raise ValueError("invalid spi")
    try:
        protocol = str(sa["protocol"]).lower()
    except Exception:
        raise ValueError("invalid sa") from None
    if protocol not in SA_PROTOCOLS:
        raise ValueError("invalid sa")
    try:
        mode = str(sa["mode"]).lower()
    except Exception:
        raise ValueError("invalid sa") from None
    if mode not in SA_MODES:
        raise ValueError("invalid sa")
    try:
        src = str(sa["src"])
        dst = str(sa["dst"])
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        raise ValueError("invalid sa") from None
    if "selector" in sa and sa["selector"] is not None:
        if not isinstance(sa["selector"], dict):
            raise ValueError("invalid sa")
        selector = dict(sa["selector"])
    else:
        selector = {}
    expires_at = sa.get("expires_at")
    if expires_at is not None and (
        not isinstance(expires_at, int) or isinstance(expires_at, bool)
    ):
        raise ValueError("invalid sa")
    return {
        "spi": spi,
        "src": src,
        "dst": dst,
        "protocol": protocol,
        "mode": mode,
        "selector": selector,
        "expires_at": expires_at,
        "key": str(sa.get("key") or ""),
    }


def _check_port(selector, policy, problems, field, wildcard_name, bad_name):
    if field not in policy:
        return
    low, high = policy[field]
    port = selector.get(field)
    if port is None:
        problems.append(wildcard_name)
        return
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not 0 <= port <= PORT_MAX
        or not low <= port <= high
    ):
        problems.append(bad_name)


def check_selector(selector, policy=None):
    """Return the sorted problems seen in one SA selector."""
    policy = dict(policy or {})
    problems = []
    if "src" in policy and not _in_prefixes(selector.get("src"), policy["src"]):
        problems.append("bad-src")
    if "dst" in policy and not _in_prefixes(selector.get("dst"), policy["dst"]):
        problems.append("bad-dst")
    protocols = policy.get("protocols")
    if protocols is not None and selector.get("protocol") not in protocols:
        problems.append("bad-protocol:%s" % selector.get("protocol"))
    _check_port(selector, policy, problems, "sport", "wildcard-sport", "bad-sport")
    _check_port(selector, policy, problems, "dport", "wildcard-dport", "bad-dport")
    if "modes" in policy and selector.get("mode") not in policy["modes"]:
        problems.append("bad-mode")
    if "now" in policy:
        expires_at = selector.get("expires_at")
        if expires_at is not None and expires_at <= policy["now"]:
            problems.append("expired-sa")
    return sorted(problems)


def check_replay(seq, window):
    """Return ``(accepted, updated_window)`` for one sequence number."""
    if (
        not isinstance(seq, int)
        or isinstance(seq, bool)
        or not 1 <= seq <= SEQUENCE_MAX
    ):
        raise ValueError("sequence out of range")
    state = dict(window or {})
    size = state.get("size", DEFAULT_WINDOW_SIZE)
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 1 <= size <= WINDOW_MAX
    ):
        raise ValueError("window size out of range")
    highest = state.get("highest")
    seen = sorted(set(int(item) for item in (state.get("seen") or [])))

    if highest is None:
        return True, {"size": size, "highest": seq, "seen": [seq]}

    if seq > highest:
        # Slide the upper edge and evict entries at or below the lower edge.
        updated = sorted(item for item in seen + [seq] if item > seq - size)
        return True, {"size": size, "highest": seq, "seen": updated}

    # Outside the lower edge of the window: replay or wrap-around, reject.
    if seq <= highest - size:
        return False, {"size": size, "highest": highest, "seen": seen}

    # Inside the window: already recorded is a replay, otherwise accept.
    if seq in seen:
        return False, {"size": size, "highest": highest, "seen": seen}
    return True, {
        "size": size,
        "highest": highest,
        "seen": sorted(seen + [seq]),
    }


def apply_sa(sa, table):
    """Install one SA into a table keyed by SPI, rejecting collisions."""
    normalized = parse_sa(sa)
    installed = dict(table or {})
    if normalized["spi"] in installed:
        raise ValueError("spi conflict")
    installed[normalized["spi"]] = normalized
    return installed


def batch_check(items):
    """Check several independent ``(seq, window)`` replay items."""
    return [check_replay(seq, window) for seq, window in items]
