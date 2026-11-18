from pathlib import Path

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from redforge.nmap_parser import parse_nmap
from redforge.pg_models import HostRecord, ScanImport, ServiceRecord


def ingest_nmap(db: Session, path: str | Path) -> dict:
    hosts, services, digest = parse_nmap(path)

    with db.begin():
        result = db.execute(
            insert(ScanImport)
            .values(sha256=digest, source="nmap")
            .on_conflict_do_nothing(index_elements=["sha256"])
            .returning(ScanImport.sha256)
        )

        if result.scalar_one_or_none() is None:
            return {"status": "duplicate", "sha256": digest}

        for host in hosts:
            db.execute(
                insert(HostRecord)
                .values(address=host.address, hostname=host.hostname)
                .on_conflict_do_update(
                    index_elements=["address"],
                    set_={"hostname": host.hostname},
                )
            )

        for service in services:
            db.execute(
                insert(ServiceRecord)
                .values(
                    host_address=service.host_address,
                    port=service.port,
                    protocol=service.protocol,
                    name=service.name,
                    product=service.product,
                    version=service.version,
                )
                .on_conflict_do_update(
                    constraint="services_host_address_port_protocol_key",
                    set_={
                        "name": service.name,
                        "product": service.product,
                        "version": service.version,
                    },
                )
            )

    return {
        "status": "imported",
        "sha256": digest,
        "hosts": len(hosts),
        "services": len(services),
    }
