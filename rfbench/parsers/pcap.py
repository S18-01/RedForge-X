"""Native packet-capture analysis (classic pcap and pcapng; Ethernet, Linux cooked, raw IPv4 over TCP).

Heuristic, single-segment detectors for evidence a defender cares about:
  * cleartext credentials in use (FTP USER/PASS, Telnet login, HTTP Basic / password form posts)
  * SMBv1 in use
  * weak TLS versions negotiated (SSLv3, TLS 1.0, TLS 1.1)

Credential VALUES are never stored: the finding only records that a cleartext login happened.
No TCP reassembly is done, so a credential split across segments can be missed (false negatives are expected).
IPv6 is skipped. For other formats: `editcap -F pcap in.pcapng out.pcap` (pcapng is also read natively).
"""
from __future__ import annotations

import struct

from ..models import Host, RawFinding, Service

SERVER_PORTS = {21: "ftp", 23: "telnet", 80: "http", 8080: "http", 443: "tls", 8443: "tls", 445: "smb", 139: "smb"}
SVC_NAME = {"ftp": "ftp", "telnet": "telnet", "http": "http", "tls": "https", "smb": "microsoft-ds"}
TLS_NAMES = {0x0300: "SSLv3", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}

MAX_FILE = 512 * 1024 * 1024


class PcapError(ValueError):
    pass


# ---- container formats ------------------------------------------------------------------------
def _classic(data):
    """Return an iterator over packets if `data` is classic pcap, else None (not itself a generator)."""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        return None
    if len(data) < 24:
        raise PcapError("truncated pcap header")
    return _classic_packets(data, e)


def _classic_packets(data, e):
    linktype = struct.unpack(e + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16
        if incl > len(data) - off:  # truncated final packet
            break
        yield linktype, data[off:off + incl]
        off += incl


def _pcapng(data):
    """Return an iterator over packets if `data` is pcapng, else None."""
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        return None
    return _pcapng_packets(data)


def _pcapng_packets(data):
    e = "<"
    links = []
    off = 0
    while off + 12 <= len(data):
        btype = struct.unpack(e + "I", data[off:off + 4])[0]
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":
            bom = data[off + 8:off + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
            btype = 0x0A0D0D0A
        blen = struct.unpack(e + "I", data[off + 4:off + 8])[0]
        if blen < 12 or blen % 4 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1 and len(body) >= 8:
            links.append(struct.unpack(e + "H", body[0:2])[0])
        elif btype == 6 and len(body) >= 20:
            iface, _, _, cap, _ = struct.unpack(e + "IIIII", body[:20])
            if iface < len(links) and cap <= len(body) - 20:
                yield links[iface], body[20:20 + cap]
        elif btype == 3 and links and len(body) >= 4:
            orig = struct.unpack(e + "I", body[:4])[0]
            yield links[0], body[4:4 + min(orig, len(body) - 4)]
        off += blen


def read_packets(path):
    with open(path, "rb") as fh:
        data = fh.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise PcapError("capture larger than 512 MiB; split it first (editcap -c)")
    for reader in (_classic, _pcapng):
        it = reader(data)
        if it is not None:
            return it
    raise PcapError("not a pcap or pcapng file")


# ---- decoding ---------------------------------------------------------------------------------
def _ip_offset(linktype, pkt):
    if linktype == 1 and len(pkt) >= 14:  # Ethernet (+ one VLAN tag)
        et = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        if et == 0x8100 and len(pkt) >= 18:
            et = struct.unpack(">H", pkt[16:18])[0]
            off = 18
        return off if et == 0x0800 else None
    if linktype == 113 and len(pkt) >= 16:  # Linux cooked
        return 16 if struct.unpack(">H", pkt[14:16])[0] == 0x0800 else None
    if linktype in (101, 12):  # raw IP
        return 0
    return None


def decode_tcp(linktype, pkt):
    """Return (src_ip, sport, dst_ip, dport, payload) for IPv4/TCP packets, else None."""
    off = _ip_offset(linktype, pkt)
    if off is None or len(pkt) < off + 20:
        return None
    ip = pkt[off:]
    if ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack(">H", ip[2:4])[0]
    frag = struct.unpack(">H", ip[6:8])[0] & 0x1FFF
    if ip[9] != 6 or frag != 0 or ihl < 20 or len(ip) < ihl + 20:
        return None
    seg = ip[ihl:total] if total >= ihl else ip[ihl:]
    if len(seg) < 20:
        return None
    sport, dport = struct.unpack(">HH", seg[0:4])
    doff = (seg[12] >> 4) * 4
    if doff < 20 or doff > len(seg):
        return None
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    return src, sport, dst, dport, seg[doff:]


def _strip_iac(b):
    out, i = bytearray(), 0
    while i < len(b):
        if b[i] == 0xFF:
            i += 3 if i + 1 < len(b) and b[i + 1] in (0xFB, 0xFC, 0xFD, 0xFE) else 2
            continue
        out.append(b[i])
        i += 1
    return bytes(out)


def parse(path, clf=None):
    flows = {}
    servers = {}  # (ip, port) -> kind
    found = {}  # (ip, port, tag) -> RawFinding
    skipped_ipv6 = 0

    def add(ip, port, tag, title, detail):
        found.setdefault((ip, port, tag), RawFinding(ip, port, tag, title, "pcap", "pcap", detail=detail))

    for linktype, pkt in read_packets(path):
        d = decode_tcp(linktype, pkt)
        if d is None:
            continue
        src, sport, dst, dport, payload = d
        if dport in SERVER_PORTS:
            srv_ip, srv_port, cli, c2s = dst, dport, (src, sport), True
        elif sport in SERVER_PORTS:
            srv_ip, srv_port, cli, c2s = src, sport, (dst, dport), False
        else:
            continue
        kind = SERVER_PORTS[srv_port]
        if payload:
            servers[(srv_ip, srv_port)] = kind
        st = flows.setdefault((srv_ip, srv_port, cli), {})
        low = payload.lower()
        if kind == "ftp" and c2s:
            st["user"] = st.get("user") or low.startswith(b"user ")
            st["pass"] = st.get("pass") or low.startswith(b"pass ")
            if st["user"] and st["pass"]:
                add(srv_ip, srv_port, "cleartext_creds_observed", "Cleartext FTP login observed on the wire", "FTP USER/PASS exchange (values not stored)")
        elif kind == "telnet":
            if not c2s:
                st["login_prompt"] = st.get("login_prompt") or (b"login:" in low or b"username:" in low)
                st["pass_prompt"] = st.get("pass_prompt") or (b"password:" in low)
            elif st.get("pass_prompt") and _strip_iac(payload).strip():
                add(srv_ip, srv_port, "cleartext_creds_observed", "Cleartext Telnet login observed on the wire", "Telnet login/password prompts answered (values not stored)")
        elif kind == "http" and c2s:
            if b"authorization: basic " in low:
                add(srv_ip, srv_port, "cleartext_creds_observed", "HTTP Basic credentials sent in cleartext", "Authorization: Basic over unencrypted HTTP (value not stored)")
            elif low.startswith(b"post ") and any(k in low for k in (b"password=", b"passwd=", b"pwd=")):
                add(srv_ip, srv_port, "cleartext_creds_observed", "Password form posted over unencrypted HTTP", "POST body contained a password field (value not stored)")
        elif kind == "tls" and not c2s:
            if len(payload) >= 11 and payload[0] == 0x16 and payload[5] == 0x02:
                ver = (payload[9] << 8) | payload[10]
                if ver in TLS_NAMES:
                    add(srv_ip, srv_port, "weak_tls", f"Weak TLS version negotiated: {TLS_NAMES[ver]}", f"ServerHello selected {TLS_NAMES[ver]}")
        elif kind == "smb":
            if len(payload) >= 8 and payload[4:8] == b"\xffSMB":
                add(srv_ip, srv_port, "smbv1_enabled", "SMBv1 observed in use", "SMB1 header (0xFF 'SMB') seen on the wire")

    hosts = [Host(ip) for ip in sorted({ip for ip, _ in servers})]
    services = [Service(ip, port, "tcp", SVC_NAME[kind]) for (ip, port), kind in sorted(servers.items())]
    return hosts, services, list(found.values())
