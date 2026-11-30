"""Create an API key and the setting that turns on access control.

    python scripts/make_api_key.py dashboard viewer
    python scripts/make_api_key.py alice admin

Prints the key once (store it in a password manager; it is not saved anywhere) and the
REDFORGE_ENTERPRISE_KEYS value to put on the API server. The server keeps only the SHA-256 of each key.
Roles: viewer (read), analyst, admin.
"""
import hashlib
import json
import secrets
import sys

ROLES = ("viewer", "analyst", "admin")


def main(argv):
    if len(argv) != 3 or argv[2] not in ROLES or not argv[1].replace("-", "").replace("_", "").isalnum():
        print(__doc__)
        return 2
    name, role = argv[1], argv[2]
    key = secrets.token_urlsafe(32)
    entry = {name: {"role": role, "sha256": hashlib.sha256(key.encode()).hexdigest()}}
    print(f"API key for {name} ({role}). Shown once:\n  {key}\n")
    print("Put this on the API server (for several users, merge the objects into one):")
    print(f"  REDFORGE_ENTERPRISE_KEYS={json.dumps(entry, separators=(',', ':'))}")
    print("  REDFORGE_ENV=production\n")
    print("Clients send the key in the header  x-redforge-api-key.  The dashboard server reads it from REDFORGE_API_KEY.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
