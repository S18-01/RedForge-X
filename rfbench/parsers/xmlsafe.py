"""Scan files are untrusted input: always parse XML with defusedxml (a declared dependency), never the stdlib parser."""
from defusedxml import ElementTree as ET  # noqa: F401
