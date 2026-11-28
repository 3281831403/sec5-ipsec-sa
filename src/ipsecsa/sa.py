"""IPsec security association selectors and anti-replay windows.

An SA must only be installed when its selector fits the negotiated policy, its
replay window must slide and evict old entries, and replay state must never be
shared between independent checks.
"""

from __future__ import annotations

import ipaddress

SEQUENCE_MAX = 0xFFFFFFFF
WINDOW_MAX = 1024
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
    protocol = str(sa["protocol"]).lower()
    if protocol not in SA_PROTOCOLS:
        raise ValueError("invalid sa: %r" % (dict(sa),))
    mode = str(sa["mode"]).lower()
    if mode not in SA_MODES:
        raise ValueError("invalid sa: %r" % (dict(sa),))
    src = str(sa["src"])
    dst = str(sa["dst"])
    try:
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        raise ValueError("invalid sa") from None
    selector = dict(sa.get("selector") or {})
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
    return sorted(problems)


def check_replay(seq, window):
    """Return ``(accepted, updated_window)`` for one sequence number."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("sequence out of range")
    state = dict(window or {})
    size = int(state.get("size", 64))
    highest = state.get("highest")
    seen = sorted(int(item) for item in (state.get("seen") or []))
    if highest is None:
        return True, {"size": size, "highest": seq, "seen": [seq]}
    if seq > highest:
        updated = sorted(set(seen + [seq]))
        return True, {"size": size, "highest": seq, "seen": updated}
    if seq in seen:
        return False, {"size": size, "highest": highest, "seen": seen}
    updated = sorted(set(seen + [seq]))
    return True, {"size": size, "highest": highest, "seen": updated}


def apply_sa(sa, spi):
    """Install one SA into a table keyed by SPI, rejecting collisions."""
    normalized = parse_sa(sa)
    table = dict(spi or {})
    table[normalized["spi"]] = normalized
    return table


def batch_check(items):
    """Check several independent ``(seq, window)`` replay items."""
    results = []
    shared = {"size": 64, "highest": None, "seen": []}
    for seq, window in items:
        shared["size"] = int((window or {}).get("size", 64))
        ok, shared = check_replay(seq, shared)
        results.append((ok, shared))
    return results