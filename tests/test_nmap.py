from pathlib import Path
from redforge.nmap_parser import parse_nmap
from redforge.db import connect, store_nmap

SAMPLE = Path(__file__).resolve().parents[1] / "data/sample/nmap.xml"

def test_parse_sample():
    hosts, services, digest = parse_nmap(SAMPLE)
    assert len(hosts) == 1
    assert len(services) == 2
    assert services[0].port == 22
    assert len(digest) == 64

def test_import_idempotent(tmp_path):
    hosts, services, digest = parse_nmap(SAMPLE)
    conn = connect(tmp_path / "test.db")
    assert store_nmap(conn, hosts, services, digest)
    assert not store_nmap(conn, hosts, services, digest)
    assert conn.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 2
    conn.close()

def test_reject_wrong_document(tmp_path):
    invalid = tmp_path / "wrong.xml"
    invalid.write_text("<root/>")
    import pytest
    with pytest.raises(ValueError):
        parse_nmap(invalid)
