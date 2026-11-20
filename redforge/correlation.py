import hashlib
import json


def canonical_fingerprint(
    host_address: str,
    component_key: str,
    vulnerability_key: str,
) -> str:
    """Create a deterministic identity for one affected component and vulnerability."""
    identity = {
        "host": host_address.strip().lower(),
        "component": component_key.strip().lower(),
        "vulnerability": vulnerability_key.strip().upper(),
    }

    if not all(identity.values()):
        raise ValueError("Canonical identity fields must not be empty")

    payload = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()
