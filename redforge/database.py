import os
from pathlib import Path

from sqlalchemy import URL, create_engine
from sqlalchemy.orm import sessionmaker


def get_database_url():
    password = os.environ.get("POSTGRES_PASSWORD")
    if not password:
        env_path = Path(__file__).resolve().parent.parent / ".env"
        values = dict(
            line.split("=", 1)
            for line in env_path.read_text().splitlines()
            if "=" in line and not line.startswith("#")
        )
        password = values["POSTGRES_PASSWORD"]
    return URL.create(
        "postgresql+psycopg",
        username="redforge",
        password=password,
        host=os.environ.get("REDFORGE_DB_HOST") or os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.environ.get("REDFORGE_DB_PORT") or os.environ.get("POSTGRES_PORT", "5433")),
        database=os.environ.get("REDFORGE_DATABASE", "redforge"),
    )


engine = create_engine(get_database_url(), pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    with SessionLocal() as session:
        yield session
