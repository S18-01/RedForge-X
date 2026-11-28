FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" "sqlalchemy>=2" "psycopg[binary]" alembic \
    python-multipart pydantic pyyaml defusedxml httpx
COPY redforge ./redforge
COPY rfbench ./rfbench
COPY rules ./rules
COPY data ./data
COPY scripts ./scripts
COPY migrations ./migrations
COPY alembic.ini ./
EXPOSE 8000
CMD ["uvicorn", "redforge.api:app", "--host", "0.0.0.0", "--port", "8000"]
