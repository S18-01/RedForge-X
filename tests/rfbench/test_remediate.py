import json
import types
import unittest

from helpers import ROOT  # noqa: F401
from rfbench import remediate
from rfbench.models import Finding


def finding(pkg, inst, fixed, cve="CVE-2099-1"):
    detail = f"{pkg} {inst}; " + (f"fixed in {fixed}" if fixed else "no fix released yet")
    return Finding(id=f"{pkg}{cve}", ip="artifact:web", port=None, tag="untagged", title=cve, cves=[cve], cvss=8.0,
                   evidence=[{"source": "trivy", "type": "trivy", "detail": detail}], confidence=0.7,
                   product=pkg, version=inst)


def item(findings, title="Upgrade x to 2 or newer in web", where=("web",), kind="package upgrade"):
    return types.SimpleNamespace(id="pkg:web:x", title=title, kind=kind, where=list(where), findings=findings,
                                 cves=sorted({c for f in findings for c in f.cves}))


class Classify(unittest.TestCase):
    def test_same_major_fixed_package_is_automatic(self):
        c = remediate.classify(item([finding("libxml2", "2.9.4-1", "2.9.4-2")]))
        self.assertEqual(c["mode"], "auto")
        self.assertEqual(c["image"], "web")

    def test_major_jump_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("php7.0", "7.0.30", "8.1.2")]))["mode"], "guided")

    def test_core_library_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("libc6", "2.24", "2.24-1")]))["mode"], "guided")

    def test_no_fix_yet_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("a", "1.0", None)]))["mode"], "guided")

    def test_config_fix_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("a", "1.0", "1.1")], kind="patch/config"))["mode"], "guided")

    def test_odd_package_name_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("a;rm -rf /", "1.0", "1.1")]))["mode"], "guided")

    def test_bad_image_name_is_guided(self):
        self.assertEqual(remediate.classify(item([finding("a", "1.0", "1.1")], where=("/etc/passwd",)))["mode"], "guided")


class Apply(unittest.TestCase):
    def runner(self, build_rc=0, scan_out="{}"):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "build":
                return types.SimpleNamespace(returncode=build_rc, stdout="", stderr="boom")
            return types.SimpleNamespace(returncode=0, stdout=scan_out, stderr="")
        return run, calls

    def test_builds_patched_copy_and_verifies(self):
        run, calls = self.runner()
        r = remediate.apply_fix(item([finding("libxml2", "2.9.4-1", "2.9.4-2")]), run, lambda t: "/bin/" + t)
        self.assertEqual(r["status"], "built_and_verified")
        self.assertEqual(r["patched_image"], "web:redforge-patched")
        self.assertEqual(calls[0][:2], ["docker", "build"])  # list args, never a shell string
        self.assertNotIn("push", " ".join(calls[0]))

    def test_remaining_issue_is_reported(self):
        scan = json.dumps({"Results": [{"Vulnerabilities": [{"PkgName": "libxml2", "VulnerabilityID": "CVE-2099-1", "FixedVersion": "9"}]}]})
        run, _ = self.runner(scan_out=scan)
        r = remediate.apply_fix(item([finding("libxml2", "2.9.4-1", "2.9.4-2")]), run, lambda t: "/bin/" + t)
        self.assertEqual(r["status"], "built_partial")

    def test_build_failure_is_reported_not_raised(self):
        run, _ = self.runner(build_rc=1)
        r = remediate.apply_fix(item([finding("libxml2", "2.9.4-1", "2.9.4-2")]), run, lambda t: "/bin/" + t)
        self.assertEqual(r["status"], "failed")

    def test_guided_fix_is_never_run(self):
        run, calls = self.runner()
        r = remediate.apply_fix(item([finding("libc6", "2.24", "2.25")]), run, lambda t: "/bin/" + t)
        self.assertEqual(r["status"], "skipped")
        self.assertEqual(calls, [])

    def test_missing_docker_fails_cleanly(self):
        r = remediate.apply_fix(item([finding("libxml2", "2.9.4-1", "2.9.4-2")]), None, lambda t: None)
        self.assertEqual(r["status"], "failed")


if __name__ == "__main__":
    unittest.main()


class Deploy(unittest.TestCase):
    REPORT = {"fix_id": "f", "status": "built_and_verified", "patched_image": "web:redforge-patched", "image": "web"}

    def fake(self, image="web", privileged=False, healthy="true false", start_ok=True):
        calls = []
        old = {"Config": {"Image": image, "Env": ["A=1"], "Cmd": ["x"], "Entrypoint": None},
               "HostConfig": {"Privileged": privileged, "RestartPolicy": {"Name": "always"}, "NetworkMode": "mynet",
                              "PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
               "Mounts": [{"Type": "bind", "Source": "/d", "Destination": "/data", "RW": False}]}
        img = {"Config": {"Cmd": ["x"], "Entrypoint": None}}

        def run(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "inspect" and "--format" in cmd:
                return types.SimpleNamespace(returncode=0, stdout=healthy + "\n", stderr="")
            if cmd[1] == "inspect":
                return types.SimpleNamespace(returncode=0, stdout=json.dumps([old]), stderr="")
            if cmd[1:3] == ["image", "inspect"]:
                return types.SimpleNamespace(returncode=0, stdout=json.dumps([img]), stderr="")
            if cmd[1] == "run":
                return types.SimpleNamespace(returncode=0 if start_ok else 1, stdout="", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        return run, calls

    def test_successful_swap_keeps_backup_and_copies_settings(self):
        run, calls = self.fake()
        r = remediate.deploy_fix(self.REPORT, "web1", None, run, lambda u: True, lambda s: None)
        self.assertEqual(r["status"], "deployed")
        runcmd = next(c for c in calls if c[1] == "run")
        for part in ("--restart", "always", "--network", "mynet", "127.0.0.1:8080:80/tcp", "/d:/data:ro", "A=1"):
            self.assertIn(part, runcmd)
        self.assertIn(["docker", "rename", "web1", "web1-redforge-old"], calls)
        self.assertNotIn("A=1", json.dumps(r))  # env values never leak into the report

    def test_failed_health_check_rolls_back(self):
        run, calls = self.fake(healthy="false false")
        r = remediate.deploy_fix(self.REPORT, "web1", None, run, lambda u: True, lambda s: None)
        self.assertEqual(r["status"], "rolled_back")
        self.assertIn(["docker", "start", "web1"], calls)

    def test_failed_start_rolls_back(self):
        run, _ = self.fake(start_ok=False)
        self.assertEqual(remediate.deploy_fix(self.REPORT, "web1", None, run, lambda u: True, lambda s: None)["status"], "rolled_back")

    def test_health_url_must_pass(self):
        run, _ = self.fake()
        r = remediate.deploy_fix(self.REPORT, "web1", "http://x/", run, lambda u: False, lambda s: None)
        self.assertEqual(r["status"], "rolled_back")

    def test_wrong_container_is_refused_before_any_change(self):
        run, calls = self.fake(image="other")
        r = remediate.deploy_fix(self.REPORT, "web1", None, run, lambda u: True, lambda s: None)
        self.assertEqual(r["status"], "refused")
        self.assertFalse(any(c[1] in ("rename", "stop", "run") for c in calls))

    def test_privileged_container_is_refused(self):
        run, _ = self.fake(privileged=True)
        self.assertEqual(remediate.deploy_fix(self.REPORT, "web1", None, run, lambda u: True, lambda s: None)["status"], "refused")

    def test_unbuilt_or_partial_image_is_refused(self):
        run, _ = self.fake()
        for st in ("failed", "built_partial", "skipped"):
            self.assertEqual(remediate.deploy_fix({**self.REPORT, "status": st}, "web1", None, run)["status"], "refused")

    def test_bad_container_name_is_refused(self):
        run, _ = self.fake()
        self.assertEqual(remediate.deploy_fix(self.REPORT, "web1;rm -rf", None, run)["status"], "refused")
