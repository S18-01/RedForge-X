#!/usr/bin/env python3
"""Generate the demo lab and the benchmark scenarios (Nmap XML, .nessus, engagement YAML).

The files are *synthetic*: they imitate what Nmap and Nessus export for the lab described below,
so the project runs end to end without a real network. Replace them with your own scans.
"""
import os
import sys
from xml.sax.saxutils import quoteattr, escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

MS17 = "State: VULNERABLE\n  Risk factor: HIGH\n    Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    IDs: CVE:CVE-2017-0143"
VSFTPD = "VULNERABLE:\nvsFTPd version 2.3.4 backdoor\n  State: VULNERABLE (Exploitable)\n  IDs:  CVE:CVE-2011-2523"
MYSQL_EMPTY = "root account has empty password"


def host(ip, name, os_, ports=(), hostscripts=None, nessus=(), cred=False):
    return dict(ip=ip, name=name, os=os_, ports=list(ports), hostscripts=hostscripts or {}, nessus=list(nessus), cred=cred)


def port(p, svc, product="", version="", scripts=None):
    return (p, svc, product, version, scripts or {})


def n(pid, title, p, svc, sev, cvss, cves=(), out=""):
    return (pid, title, p, svc, sev, cvss, list(cves), out)


# ---- host library -------------------------------------------------------------------------
def web(ip="10.10.1.10", name="web01.lab.local"):
    return host(ip, name, "Ubuntu 20.04", [
        port(80, "http", "Apache httpd", "2.4.49"), port(443, "https", "Apache httpd", "2.4.49"),
        port(22, "ssh", "OpenSSH", "8.2p1")],
        nessus=[n(153942, "Apache 2.4.49 < 2.4.50 Path Traversal / Remote Code Execution", 80, "www", 3, 7.5, ["CVE-2021-41773"]),
                n(51192, "SSL Certificate Cannot Be Trusted", 443, "www", 2, 6.5)])


def ftp(ip="10.10.1.20", name="ftp01.lab.local"):
    return host(ip, name, "Debian 8", [
        port(21, "ftp", "vsftpd", "2.3.4", {"ftp-vsftpd-backdoor": VSFTPD}), port(22, "ssh", "OpenSSH", "6.7p1")],
        nessus=[n(55523, "vsftpd Smiley Face Backdoor", 21, "ftp", 4, 9.8, ["CVE-2011-2523"])])


def app(ip="10.10.2.10", name="app01.lab.local"):
    return host(ip, name, "Windows Server 2008 R2", [port(445, "microsoft-ds"), port(3389, "ms-wbt-server")],
        hostscripts={"smb-vuln-ms17-010": MS17}, cred=True,
        nessus=[n(97833, "MS17-010: Security Update for Microsoft Windows SMB Server (ETERNALBLUE)", 445, "cifs", 4, 8.1,
                  ["CVE-2017-0143", "CVE-2017-0144"]),
                n(57608, "SMB Signing not required", 445, "cifs", 2, 5.3)])


def ws(ip="10.10.2.20", name="ws01.lab.local"):
    return host(ip, name, "Windows 7", [port(445, "microsoft-ds"), port(3389, "ms-wbt-server")],
        nessus=[n(97833, "MS17-010: Security Update for Microsoft Windows SMB Server (ETERNALBLUE)", 445, "cifs", 4, 8.1, ["CVE-2017-0144"]),
                n(125313, "Microsoft Windows RDP Remote Code Execution (BlueKeep)", 3389, "msrdp", 4, 9.8, ["CVE-2019-0708"])])


def jump(ip="10.10.2.30", name="jump01.lab.local"):
    return host(ip, name, "Ubuntu 16.04", [port(22, "ssh", "OpenSSH", "7.2p2"), port(23, "telnet", "Linux telnetd")], cred=True,
        nessus=[n(94039, "Linux Kernel < 4.8.3 Local Privilege Escalation (Dirty COW)", 0, "general", 3, 7.0, ["CVE-2016-5195"]),
                n(42263, "Unencrypted Telnet Server", 23, "telnet", 2, 5.0),
                n(70658, "SSH Server CBC Mode Ciphers Enabled", 22, "ssh", 1, 2.6)])


def db(ip="10.10.3.10", name="db01.lab.local"):
    return host(ip, name, "Ubuntu 14.04", [
        port(3306, "mysql", "MySQL", "5.5.47", {"mysql-empty-password": MYSQL_EMPTY}),
        port(445, "netbios-ssn", "Samba smbd", "3.0.20"), port(22, "ssh", "OpenSSH", "6.6.1p1")],
        nessus=[n(11326, "MySQL Server Default / Blank Root Password", 3306, "mysql", 4, 9.8),
                n(55713, "Samba 'username map script' Command Execution", 445, "cifs", 3, 6.0, ["CVE-2007-2447"])])


def kiosk(ip="10.10.9.5", name="kiosk01.lab.local"):
    return host(ip, name, "Windows 7", [port(445, "microsoft-ds"), port(3389, "ms-wbt-server")],
        nessus=[n(125313, "Microsoft Windows RDP Remote Code Execution (BlueKeep)", 3389, "msrdp", 4, 9.8, ["CVE-2019-0708"]),
                n(97833, "MS17-010: Security Update for Microsoft Windows SMB Server (ETERNALBLUE)", 445, "cifs", 4, 8.1, ["CVE-2017-0144"])])


# ---- writers ------------------------------------------------------------------------------
def nmap_xml(hosts):
    o = ['<?xml version="1.0"?>', '<nmaprun scanner="nmap" args="nmap -sV -O --script smb-vuln-ms17-010,ftp-vsftpd-backdoor,mysql-empty-password -oX -" version="7.94">']
    for h in hosts:
        o.append("<host><status state=\"up\" reason=\"syn-ack\"/>")
        o.append(f'<address addr={quoteattr(h["ip"])} addrtype="ipv4"/>')
        o.append(f'<hostnames><hostname name={quoteattr(h["name"])} type="PTR"/></hostnames><ports>')
        for (p, svc, prod, ver, scripts) in h["ports"]:
            o.append(f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack"/>'
                     f'<service name={quoteattr(svc)} product={quoteattr(prod)} version={quoteattr(ver)}/>')
            for sid, out in scripts.items():
                o.append(f'<script id={quoteattr(sid)} output={quoteattr(out)}/>')
            o.append("</port>")
        o.append("</ports>")
        if h["hostscripts"]:
            o.append("<hostscript>" + "".join(f'<script id={quoteattr(k)} output={quoteattr(v)}/>' for k, v in h["hostscripts"].items()) + "</hostscript>")
        o.append(f'<os><osmatch name={quoteattr(h["os"])} accuracy="95"/></os></host>')
    o.append("</nmaprun>")
    return "\n".join(o) + "\n"


def nessus_xml(hosts, report="RedForge synthetic lab"):
    o = ['<?xml version="1.0" ?>', "<NessusClientData_v2>", f"<Report name={quoteattr(report)}>"]
    for h in hosts:
        if not h["nessus"]:
            continue
        o.append(f'<ReportHost name={quoteattr(h["name"])}><HostProperties>')
        o.append(f'<tag name="host-ip">{h["ip"]}</tag><tag name="host-fqdn">{escape(h["name"])}</tag>')
        o.append(f'<tag name="operating-system">{escape(h["os"])}</tag><tag name="Credentialed_Scan">{"true" if h["cred"] else "false"}</tag>')
        o.append("</HostProperties>")
        for (pid, title, p, svc, sev, cvss, cves, out) in h["nessus"]:
            o.append(f'<ReportItem port="{p}" svc_name={quoteattr(svc)} protocol="tcp" severity="{sev}" pluginID="{pid}" pluginName={quoteattr(title)}>')
            o.append(f"<cvss3_base_score>{cvss}</cvss3_base_score>")
            for c in cves:
                o.append(f"<cve>{c}</cve>")
            o.append(f"<plugin_output>{escape(out)}</plugin_output></ReportItem>")
        o.append("</ReportHost>")
    o += ["</Report>", "</NessusClientData_v2>"]
    return "\n".join(o) + "\n"


def write(dirpath, hosts, engagement_yaml, answer_key=None):
    os.makedirs(dirpath, exist_ok=True)
    with open(os.path.join(dirpath, "nmap.xml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(nmap_xml(hosts))
    with open(os.path.join(dirpath, "nessus.nessus"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(nessus_xml(hosts))
    with open(os.path.join(dirpath, "engagement.yaml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(engagement_yaml)
    if answer_key:
        with open(os.path.join(dirpath, "answer_key.yaml"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(answer_key)


# ---- scenarios ----------------------------------------------------------------------------
LAB_ENG = """\
# Engagement file: what you may test, how the network is segmented, what matters.
name: redforge-demo-lab
authorized: ["10.10.0.0/16", "*.lab.local"]     # fail-closed scope guard: anything else is dropped at ingest
zones:
  internet: {cidrs: []}
  dmz:   {cidrs: ["10.10.1.0/24"]}
  corp:  {cidrs: ["10.10.2.0/24"]}
  data:  {cidrs: ["10.10.3.0/24"]}
  guest: {cidrs: ["10.10.9.0/24"]}
flows:                                           # allowed traffic between zones (same-zone traffic is always allowed)
  - {id: F1, from: internet, to: dmz,   ports: [80, 443, 21], name: "Internet to DMZ web/FTP"}      # no fix_effort = business-critical, never offered as a fix
  - {id: F2, from: dmz,      to: corp,  ports: [445, 22],     name: "DMZ to corp SMB/SSH (legacy rule)", fix_effort: 4}
  - {id: F3, from: corp,     to: data,  ports: [3306, 445],   name: "Corp to data DB/SMB",             fix_effort: 6}
  - {id: F4, from: internet, to: guest, ports: [3389],        name: "Internet to guest kiosk RDP",     fix_effort: 2}
credential_domains:
  corp-admin: ["10.10.2.10", "10.10.2.30", "10.10.3.10"]   # hosts sharing an admin credential
crown_jewels:
%s
personas: {opportunist: 0.3, insider: 0.3, targeted: 0.4}   # weights
simulation: {runs: 5000, seed: 1337, correlation: 0.7}
"""

JEWELS_ALL = """\
  - {host: "10.10.3.10", min_level: user, value: 500000, name: "Customer database"}
  - {host: "10.10.2.10", min_level: root, value: 150000, name: "File server"}
  - {host: "10.10.1.10", min_level: user, value: 30000,  name: "Public website"}"""
JEWEL_DB = """\
  - {host: "10.10.3.10", min_level: user, value: 500000, name: "Customer database"}"""

LAB_HOSTS = [web(), ftp(), app(), ws(), jump(), db(), kiosk()]


def scenario_s1():
    key = "# Hand-derived answer key.\n# The only host in the data zone is reachable solely over the corp->data flow (F3),\n# so blocking F3 is the unique single-fix solution.\nmin_fixes: 1\noptimal_sets:\n  - [\"net:F3\"]\n"
    return LAB_HOSTS, LAB_ENG % JEWEL_DB, key


def scenario_s2():
    hosts = [web("10.20.1.10", "web01.lab.local")]
    hosts += [ftp(f"10.20.2.{10 + i}", f"ftp{i}.lab.local") for i in range(1, 7)]
    hosts[1:] = [h for h in hosts[1:]]
    d = host("10.20.2.50", "db01.lab.local", "Ubuntu 14.04", [port(3306, "mysql", "MySQL", "5.5.47", {"mysql-empty-password": MYSQL_EMPTY})],
             nessus=[n(11326, "MySQL Server Default / Blank Root Password", 3306, "mysql", 4, 9.8)])
    hosts.append(d)
    eng = """\
name: s2-flat-same-version
authorized: ["10.20.0.0/16", "*.lab.local"]
zones:
  internet: {cidrs: []}
  dmz:    {cidrs: ["10.20.1.0/24"]}
  office: {cidrs: ["10.20.2.0/24"]}
flows:
  - {id: F1, from: internet, to: dmz,    ports: [80, 443], name: "Internet to web"}
  - {id: F2, from: dmz,      to: office, ports: [21],      name: "DMZ to office FTP", fix_effort: 4}
crown_jewels:
  - {host: "10.20.2.50", min_level: user, value: 400000, name: "Customer database"}
personas: {opportunist: 0.5, targeted: 0.5}
simulation: {runs: 5000, seed: 1337, correlation: 0.7}
"""
    key = ("# Hand-derived answer key.\n# One entry path (web01 Apache) and one exit (db blank password), joined by flows F1/F2.\n"
           "# Any single cut disconnects the jewel: patch web01, block F2, fix the DB password,\n# or patch vsftpd on all six office hosts at once.\n"
           "min_fixes: 1\noptimal_sets:\n  - [\"net:F2\"]\n  - [\"patch:db_blank_password@10.20.2.50\"]\n  - [\"patch:ftp_backdoor\"]\n  - [\"patch:web_rce_apache@10.20.1.10\"]\n")
    # the web host must be the only Apache; ftp hosts live in 'office' (10.20.2.x)
    return hosts, eng, key


def scenario_s3():
    web1 = web("10.30.1.10", "web01.lab.local")
    vpn = host("10.30.1.20", "vpn01.lab.local", "Debian 9", [port(8080, "http", "Tomcat", "9.0")],
               nessus=[n(34849, "Web Application Default Credentials (admin/admin)", 8080, "www", 4, 9.0)])
    jmp = jump("10.30.2.30", "jump01.lab.local")
    appx = app("10.30.2.10", "app01.lab.local")
    dbx = host("10.30.3.10", "db01.lab.local", "Windows Server 2016", [port(445, "microsoft-ds"), port(3389, "ms-wbt-server")])
    eng = """\
name: s3-credential-bridge
authorized: ["10.30.0.0/16", "*.lab.local"]
zones:
  internet: {cidrs: []}
  dmz:  {cidrs: ["10.30.1.0/24"]}
  corp: {cidrs: ["10.30.2.0/24"]}
  data: {cidrs: ["10.30.3.0/24"]}
flows:
  - {id: F1, from: internet, to: dmz,  ports: [80, 443, 8080], name: "Internet to DMZ"}
  - {id: F2, from: dmz,      to: corp, ports: [22, 445],       name: "DMZ to corp admin", fix_effort: 4}
  - {id: F3, from: corp,     to: data, ports: [445, 3389],     name: "Corp to data admin access", fix_effort: 8}
credential_domains:
  corp-admin: ["10.30.2.10", "10.30.2.30", "10.30.3.10"]
crown_jewels:
  - {host: "10.30.3.10", min_level: user, value: 600000, name: "Finance database server"}
personas: {opportunist: 0.3, insider: 0.3, targeted: 0.4}
simulation: {runs: 5000, seed: 1337, correlation: 0.7}
"""
    # The data host has no vulnerabilities at all: it falls only through credential reuse from a root foothold in corp.
    key = ("# Hand-derived answer key.\n# db01 has no vulnerabilities; it falls only through credential reuse after root on app01/jump01 (insider\n"
           "# starts in corp and can exploit MS17-010 on app01 directly). Cutting reuse or the corp->data flow is the only single fix.\n"
           "min_fixes: 1\noptimal_sets:\n  - [\"creds:corp-admin\"]\n  - [\"net:F3\"]\n")
    return [web1, vpn, appx, jmp, dbx], eng, key


BURP_ISSUES = [
    # name, path, severity, confidence
    ("SQL injection", "/login.php", "High", "Certain"),
    ("Cleartext submission of password", "/login.php", "Medium", "Firm"),
    ("Cross-site scripting (reflected)", "/search.php", "Medium", "Firm"),
    ("Frameable response (potential Clickjacking)", "/", "Information", "Firm"),
]


def burp_xml(ip="10.10.1.10", url="http://web01.lab.local", issues=BURP_ISSUES):
    o = ['<?xml version="1.0"?>', '<issues burpVersion="2024.5">']
    for n_, (name, path_, sev, conf) in enumerate(issues, 1):
        o.append(f'<issue><serialNumber>{1000 + n_}</serialNumber><type>{2097152 + n_}</type><name>{escape(name)}</name>'
                 f'<host ip="{ip}">{escape(url)}</host><path><![CDATA[{path_}]]></path><location><![CDATA[{path_}]]></location>'
                 f'<severity>{sev}</severity><confidence>{conf}</confidence></issue>')
    o.append("</issues>")
    return "\n".join(o) + "\n"


MSF_LOG = """\
[*] resource (redforge_checks.rc)> use auxiliary/scanner/smb/smb_ms17_010
[+] 10.10.2.20:445        - Host is likely VULNERABLE to MS17-010! - Windows 7 Professional 7601 Service Pack 1 x64 (64-bit)
[*] 10.10.2.20:445        - Scanned 1 of 1 hosts (100% complete)
[*] resource (redforge_checks.rc)> use exploit/multi/http/apache_normalize_path_rce
[+] 10.10.1.10:80 - The target is vulnerable.
"""


def recheck_xml(ip, port, script, output):
    return ('<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="targeted recheck">\n'
            f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}">'
            f'<state state="open"/><service name="mysql"/><script id={quoteattr(script)} output={quoteattr(output)}/></port></ports></host>\n</nmaprun>\n')


def main():
    lab = os.path.join(ROOT, "rfbench", "examples", "lab")
    write(lab, LAB_HOSTS, LAB_ENG % JEWELS_ALL)
    with open(os.path.join(lab, "burp.xml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(burp_xml())
    from rfbench import _pcapgen
    _pcapgen.write_pcap(os.path.join(lab, "capture.pcap"), _pcapgen.demo_lab_capture())
    with open(os.path.join(lab, "msf_check_output.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(MSF_LOG)
    with open(os.path.join(lab, "recheck_db01_fixed.xml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(recheck_xml("10.10.3.10", 3306, "mysql-empty-password", "No accounts with blank credentials found"))
    with open(os.path.join(lab, "recheck_db01_still_vulnerable.xml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(recheck_xml("10.10.3.10", 3306, "mysql-empty-password", MYSQL_EMPTY))
    for name, fn in (("s1_chokepoint", scenario_s1), ("s2_flat_same_version", scenario_s2), ("s3_credential_bridge", scenario_s3)):
        hosts, eng, key = fn()
        write(os.path.join(ROOT, "benchmarks", "scenarios", name), hosts, eng, key)
    print("sample data written")


if __name__ == "__main__":
    sys.exit(main())
