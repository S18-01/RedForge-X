import json
from redforge.trivy_parser import parse_trivy


def test_lang_pkgs_use_artifact_name(tmp_path):
    vuln = {"VulnerabilityID": "CVE-2025-1", "PkgName": "jws", "InstalledVersion": "0.2.6", "Severity": "HIGH"}
    doc = {"ArtifactName": "bkimminich/juice-shop", "Results": [
        {"Target": "bkimminich/juice-shop (debian 12.5)", "Class": "os-pkgs", "Vulnerabilities": [dict(vuln, PkgName="libc6")]},
        {"Target": "Node.js", "Class": "lang-pkgs", "Type": "node-pkg", "Vulnerabilities": [vuln]}]}
    p = tmp_path / "t.json"; p.write_text(json.dumps(doc))
    f, _ = parse_trivy(p)
    assert f[1].target == "bkimminich/juice-shop"
    assert f[0].target.startswith("bkimminich/juice-shop")
