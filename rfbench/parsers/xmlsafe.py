"""Use defusedxml when available (recommended for untrusted scan files)."""
try:  # pragma: no cover
    from defusedxml import ElementTree as ET  # type: ignore
    SAFE = True
except Exception:  # pragma: no cover
    import xml.etree.ElementTree as ET
    SAFE = False
