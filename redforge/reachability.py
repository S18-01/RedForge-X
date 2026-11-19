from typing import Any


def find_host_zone(topology: dict[str, Any], host: str) -> str | None:
    """Find the network zone containing a host."""
    for zone_name, zone in topology["zones"].items():
        if host in zone.get("hosts", []):
            return zone_name
    return None


def can_reach(
    topology: dict[str, Any],
    source: str,
    destination: str,
    port: int,
) -> bool:
    """Check direct network reachability on a destination port.

    Source and destination can be host addresses or zone names.
    Same-zone traffic is assumed permitted for this synthetic model.
    """
    zones = topology["zones"]

    source_zone = (
        source if source in zones
        else find_host_zone(topology, source)
    )
    destination_zone = (
        destination if destination in zones
        else find_host_zone(topology, destination)
    )

    if source_zone is None or destination_zone is None:
        return False

    if source_zone == destination_zone:
        return True

    for flow in topology["flows"]:
        if (
            flow["source"] == source_zone
            and flow["destination"] == destination_zone
            and port in flow["ports"]
        ):
            return True

    return False
