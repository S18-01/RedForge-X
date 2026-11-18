import os
from pathlib import Path

from sqlalchemy import URL, create_engine
from sqlalchemy.orm import sessionmaker


def get_database_url():
    env_path = Path(__file__).resolve().parent.parent / ".env"
    values = dict(
        line.split("=", 1)
        for line in env_path.read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )
    return URL.create(
        "postgresql+psycopg",
        username="redforge",
        password=os.environ.get("POSTGRES_PASSWORD") or values["POSTGRES_PASSWORD"],
        host="127.0.0.1",
        port=5433,
        database="redforge",
    )


engine = create_engine(get_database_url(), pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    with SessionLocal() as session:
        yield session
