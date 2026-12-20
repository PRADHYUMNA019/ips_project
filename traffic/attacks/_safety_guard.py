"""Safety guard ensuring attack generators never target external/public hosts (Synopsis §5, Rule R7)."""

from __future__ import annotations

import ipaddress

ALLOWED_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def assert_isolated_target(target_ip: str) -> None:
    """Raise ValueError unless target_ip is an RFC1918 or loopback testbed address."""
    try:
        addr = ipaddress.ip_address(target_ip.strip())
    except ValueError as exc:
        raise ValueError(f"Refusing non-IP attack target {target_ip!r} (must be RFC1918/loopback testbed IP)") from exc
    if not any(addr in net for net in ALLOWED_NETWORKS):
        raise ValueError(
            f"SAFETY GUARD BLOCKED external target {target_ip!r}: "
            "attack generators may only target isolated RFC1918/loopback testbed addresses."
        )
