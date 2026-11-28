import os

# Tests must never touch the real database. This runs before any test module imports redforge.database.
# Create the test database once with scripts/setup_test_db.ps1.
os.environ.setdefault("REDFORGE_DATABASE", "redforge_test")

import pytest


@pytest.fixture(autouse=True)
def _reset_upload_rate_limit():
    """The limiter is process-wide; start every test with an empty window."""
    try:
        from redforge import rate_limit
    except ImportError:  # engine-only environment without FastAPI
        yield
        return

    rate_limit.reset()
    yield
    rate_limit.reset()
