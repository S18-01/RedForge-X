from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from redforge.database import get_db
from redforge.nessus_ingest import ingest_nessus
from redforge.nuclei_ingest import ingest_nuclei
from redforge.trivy_ingest import ingest_trivy

router = APIRouter(prefix="/api/scans", tags=["scans"])

MAX_UPLOAD_BYTES = 10 * 1024 * 1024

SCANNERS = {
    "nessus": (ingest_nessus, {".nessus"}),
    "nuclei": (ingest_nuclei, {".jsonl"}),
    "trivy": (ingest_trivy, {".json"}),
}


def process_upload(scanner: str, file: UploadFile, db: Session) -> dict:
    ingest, allowed_extensions = SCANNERS[scanner]

    filename = file.filename or ""
    if Path(filename).suffix.lower() not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file extension for {scanner}",
        )

    try:
        with TemporaryDirectory(prefix="redforge_scan_") as directory:
            destination = Path(directory) / ("upload" + Path(filename).suffix.lower())
            total = 0

            with destination.open("wb") as output:
                while chunk := file.file.read(1024 * 1024):
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail="Maximum upload size is 10 MB",
                        )
                    output.write(chunk)

            if total == 0:
                raise HTTPException(status_code=400, detail="Empty scan report")

            try:
                return ingest(db, destination)
            except ValueError as error:
                db.rollback()
                raise HTTPException(status_code=400, detail=str(error)) from error
            except SQLAlchemyError as error:
                db.rollback()
                raise HTTPException(
                    status_code=500,
                    detail="Database operation failed",
                ) from error
    finally:
        file.file.close()


@router.post("/nessus")
def upload_nessus(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    return process_upload("nessus", file, db)


@router.post("/nuclei")
def upload_nuclei(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    return process_upload("nuclei", file, db)


@router.post("/trivy")
def upload_trivy(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    return process_upload("trivy", file, db)
