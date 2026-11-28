# Creates the separate test database and applies migrations. Run once from the project folder:
#   .\scripts\setup_test_db.ps1
# Needs the Postgres container from compose.yaml to be running (default name: redforge-postgres).
param([string]$Container = "redforge-postgres")

$exists = docker exec $Container psql -U redforge -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='redforge_test'"
if ($exists -ne "1") {
    docker exec $Container psql -U redforge -d postgres -c "CREATE DATABASE redforge_test"
}
$env:REDFORGE_DATABASE = "redforge_test"
.\.venv313\Scripts\python.exe -m alembic upgrade head
Write-Host "Test database ready. Run: .\.venv313\Scripts\python.exe -m pytest -q"
