"""Small in-memory rate limit for upload endpoints (per client address, sliding window).

Good enough for one API process. Behind several workers or a load balancer, rate-limit at the proxy as well.
Set REDFORGE_UPLOAD_LIMIT (requests per minute per client, default 20; 0 turns it off).
"""
import os
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request

_HITS: dict = defaultdict(deque)
_LOCK = Lock()
WINDOW_SECONDS = 60.0


def _limit() -> int:
    try:
        return int(os.getenv("REDFORGE_UPLOAD_LIMIT", "20"))
    except ValueError:
        return 20


def reset() -> None:
    with _LOCK:
        _HITS.clear()


def upload_rate_limit(request: Request) -> None:
    limit = _limit()
    if limit <= 0:
        return
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _LOCK:
        hits = _HITS[client]
        while hits and now - hits[0] > WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= limit:
            retry = max(1, int(WINDOW_SECONDS - (now - hits[0])))
            raise HTTPException(429, "Too many uploads; slow down", headers={"Retry-After": str(retry)})
        hits.append(now)
