"""Tiny packet-capture writer used to generate the demo capture and in tests (not a general tool)."""
from __future__ import annotations

import struct


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def tcp_packet(src, sport, dst, dport, payload=b"", seq=1, vlan=False):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 8192, 0, 0) + payload
    total = 20 + len(tcp)
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0, 64, 6, 0,
                      bytes(int(x) for x in src.split(".")), bytes(int(x) for x in dst.split(".")))
    hdr = hdr[:10] + struct.pack(">H", _csum(hdr)) + hdr[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    eth += (b"\x81\x00\x00\x01" if vlan else b"") + b"\x08\x00"
    return eth + hdr + tcp


def write_pcap(path, packets, big_endian=False):
    e = ">" if big_endian else "<"
    with open(path, "wb") as fh:
        fh.write(struct.pack(e + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(packets):
            fh.write(struct.pack(e + "IIII", 1_700_000_000 + i, 0, len(p), len(p)) + p)


def write_pcapng(path, packets):
    def block(btype, body):
        pad = (-len(body)) % 4
        body += b"\0" * pad
        total = 12 + len(body)
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535))
    for i, p in enumerate(packets):
        out += block(6, struct.pack("<IIIII", 0, 0, i, len(p), len(p)) + p)
    with open(path, "wb") as fh:
        fh.write(out)


def tls_server_hello(version):
    hs = b"\x02" + b"\x00\x00\x26" + struct.pack(">H", version) + b"\x00" * 32 + b"\x00" + b"\x00\x2f" + b"\x00"
    return b"\x16" + struct.pack(">H", version) + struct.pack(">H", len(hs)) + hs


def smb1_negotiate_response():
    return b"\x00\x00\x00\x55" + b"\xffSMB" + b"\x72" + b"\x00" * 60


def demo_lab_capture():
    """Traffic matching the synthetic demo lab (credential values are obvious fakes and are never stored by the parser)."""
    P = []
    # Telnet login jump01 <- ws01
    c, s = ("10.10.2.20", 51000), ("10.10.2.30", 23)
    P += [tcp_packet(*s, *c, b"\xff\xfd\x18login: "), tcp_packet(*c, *s, b"labuser\r\n"),
          tcp_packet(*s, *c, b"Password: "), tcp_packet(*c, *s, b"labpass\r\n"), tcp_packet(*s, *c, b"Last login: Mon\r\n")]
    # FTP login on ftp01 from ws01
    c, s = ("10.10.2.20", 51100), ("10.10.1.20", 21)
    P += [tcp_packet(*s, *c, b"220 (vsFTPd 2.3.4)\r\n"), tcp_packet(*c, *s, b"USER labuser\r\n"),
          tcp_packet(*s, *c, b"331 Please specify the password.\r\n"), tcp_packet(*c, *s, b"PASS labpass\r\n")]
    # HTTP Basic to web01
    c, s = ("10.10.2.20", 51200), ("10.10.1.10", 80)
    P += [tcp_packet(*c, *s, b"GET /admin HTTP/1.1\r\nHost: web01.lab.local\r\nAuthorization: Basic bGFidXNlcjpsYWJwYXNz\r\n\r\n")]
    # SMBv1 negotiate response from app01
    c, s = ("10.10.2.20", 51300), ("10.10.2.10", 445)
    P += [tcp_packet(*s, *c, smb1_negotiate_response())]
    # TLS 1.0 ServerHello from web01:443 and TLS 1.2 from app01? (app01 has no 443; use web01 only)
    c, s = ("10.10.2.20", 51400), ("10.10.1.10", 443)
    P += [tcp_packet(*s, *c, tls_server_hello(0x0301))]
    return P
