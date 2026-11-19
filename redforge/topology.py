from pathlib import Path
from typing import Any

import yaml


DEFAULT_TOPOLOGY = Path("data/sample/topology.yaml")


def load_topology(path: str | Path = DEFAULT_TOPOLOGY) -> dict[str, Any]:
    """Load and validate a synthetic network topology."""
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(f"Topology file not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        topology = yaml.safe_load(file)

    if not isinstance(topology, dict):
        raise ValueError("Topology must be a YAML mapping")

    zones = topology.get("zones")
    flows = topology.get("flows")
    jewels = topology.get("crown_jewels")

    if not isinstance(zones, dict) or not zones:
        raise ValueError("Topology requires network zones")

    if not isinstance(flows, list):
        raise ValueError("Topology requires a flows list")

    if not isinstance(jewels, list):
        raise ValueError("Topology requires a crown_jewels list")

    known_hosts = set()

    for zone_name, zone in zones.items():
        if not isinstance(zone, dict):
            raise ValueError(f"Invalid zone: {zone_name}")

        hosts = zone.get("hosts", [])

        if not isinstance(hosts, list):
            raise ValueError(f"Invalid hosts in zone: {zone_name}")

        for host in hosts:
            if not isinstance(host, str):
                raise ValueError(f"Host must be a string: {host}")
            if host in known_hosts:
                raise ValueError(f"Duplicate host: {host}")
            known_hosts.add(host)

    for flow in flows:
        if not isinstance(flow, dict):
            raise ValueError("Each flow must be a mapping")

        source = flow.get("source")
        destination = flow.get("destination")

        if source not in zones or destination not in zones:
            raise ValueError(f"Unknown zone in flow: {flow}")

        ports = flow.get("ports")

        if not isinstance(ports, list) or not all(
            isinstance(port, int) and not isinstance(port, bool)
            and 1 <= port <= 65535 for port in ports
        ):
            raise ValueError(f"Invalid ports in flow: {flow}")

    for jewel in jewels:
        if not isinstance(jewel, dict):
            raise ValueError("Each crown jewel must be a mapping")

        if jewel.get("host") not in known_hosts:
            raise ValueError(f"Unknown crown jewel host: {jewel}")

        value = jewel.get("value")

        if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
            raise ValueError(f"Invalid crown jewel value: {jewel}")

    return topology
