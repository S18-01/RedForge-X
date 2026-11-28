import os
from pathlib import Path
from sqlalchemy import URL, create_engine, pool
from alembic import context
from logging.config import fileConfig

config = context.config
if config.config_file_name:
    fileConfig(config.config_file_name)

from redforge.pg_models import Base
import redforge.evidence_models  # Register unified evidence tables
target_metadata = Base.metadata

def database_url():
    password = os.environ.get("POSTGRES_PASSWORD")
    if not password:
        values = dict(
            line.split("=", 1)
            for line in Path(".env").read_text().splitlines()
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

def run_migrations_offline():
    context.configure(
        url=database_url().render_as_string(hide_password=False),
        target_metadata=target_metadata,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()

def run_migrations_online():
    engine = create_engine(database_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
