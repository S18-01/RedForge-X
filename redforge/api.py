from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

from redforge.database import get_db

app = FastAPI(
    title="RedForge X API",
    description="Enterprise Vulnerability Intelligence and Attack Path Analysis",
    version="0.1.0",
)


@app.get("/health")
def health():
    return {"status": "ok", "service": "redforge-x-api"}


@app.get("/health/database")
def database_health(db: Session = Depends(get_db)):
    database = db.execute(text("SELECT current_database()")).scalar_one()
    return {"status": "ok", "database": database}

from redforge.pg_models import HostRecord, ServiceRecord


@app.get("/api/hosts")
def list_hosts(db: Session = Depends(get_db)):
    hosts = db.query(HostRecord).order_by(HostRecord.address).all()
    return {
        "count": len(hosts),
        "hosts": [
            {"address": host.address, "hostname": host.hostname}
            for host in hosts
        ],
    }


@app.get("/api/services")
def list_services(db: Session = Depends(get_db)):
    services = db.query(ServiceRecord).order_by(
        ServiceRecord.host_address, ServiceRecord.port
    ).all()
    return {
        "count": len(services),
        "services": [
            {
                "host_address": service.host_address,
                "port": service.port,
                "protocol": service.protocol,
                "name": service.name,
                "product": service.product,
                "version": service.version,
            }
            for service in services
        ],
    }
