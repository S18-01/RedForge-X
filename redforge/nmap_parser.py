from pathlib import Path
import hashlib
from defusedxml import ElementTree as ET
from .models import Host, Service

def parse_nmap(path: str | Path) -> tuple[list[Host], list[Service], str]:
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    root = ET.fromstring(raw)
    if root.tag != "nmaprun":
        raise ValueError("Expected an Nmap XML document")
    hosts, services = [], []
    for node in root.findall("host"):
        status = node.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = next((a.get("addr") for a in node.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue
        hostname = node.find("./hostnames/hostname")
        hosts.append(Host(address=address, hostname=hostname.get("name") if hostname is not None else None))
        for port in node.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            services.append(Service(host_address=address, port=int(port.get("portid")), protocol=port.get("protocol", "tcp"), name=svc.get("name") if svc is not None else None, product=svc.get("product") if svc is not None else None, version=svc.get("version") if svc is not None else None))
    return hosts, services, digest
