"""Decide which fixes are safe to apply automatically, and apply those the safe way.

Safe means: the fix only needs a package upgrade, a fixed version already exists, the upgrade stays inside the
same major version, and it is not a core system library. For those we build a PATCHED COPY of the container image
(original untouched), rescan it, and report. Nothing is ever deployed automatically; a person ships the new image.

Everything else (no fix released, major version jump, core libraries, config or code changes) is "guided":
the person gets the exact steps and how to verify, but nothing is run for them.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,99}$")
IMG_RE = re.compile(r"^[a-z0-9][a-z0-9._/\-]{0,127}(:[A-Za-z0-9._\-]{1,64})?$")
FIXED_RE = re.compile(r"fixed in (\S+)")
# Upgrading these can change behaviour of everything on the host, so a human should test first.
CORE = {"libc6", "libc-bin", "libc-dev-bin", "libc6-dev", "systemd", "libsystemd0", "dpkg", "apt", "bash",
        "base-files", "init", "login", "passwd", "util-linux", "musl", "busybox", "glibc"}


def _major(version: str) -> str:
    v = version.split(":", 1)[-1]  # drop epoch
    m = re.match(r"(\d+)", v)
    return m.group(1) if m else v


def _pkg_versions(item):
    """{package: (installed, fixed or None)} from the findings behind a fix."""
    out = {}
    for f in item.findings:
        if not f.product:
            continue
        m = FIXED_RE.search(f.evidence[0]["detail"]) if f.evidence else None
        inst, fixed = out.get(f.product, (f.version, None))
        out[f.product] = (f.version or inst, m.group(1) if m else fixed)
    return out


def _guided(reason, packages=()):
    return {"mode": "guided", "reason": reason, "packages": sorted(packages), "image": None}


def classify(item) -> dict:
    """Return {"mode": "auto"|"guided", "reason", "packages", "image"} for one FixItem."""
    if item.kind != "package upgrade":
        return _guided("This is a configuration or code change. Follow the steps; RedForge will not change it for you.")
    live = [w for w in item.where if w.startswith("live: ")]
    images = [w for w in item.where if not w.startswith("live: ")]
    if len(images) != 1 or not IMG_RE.match(images[0]) or live:
        return _guided("It is not a single container image we can rebuild safely. Follow the steps by hand.")
    pkgs = _pkg_versions(item)
    if not pkgs:
        return _guided("No package details were found for this fix.")
    names = set(pkgs)
    if any(f.evidence and "language package" in f.evidence[0]["detail"] for f in item.findings):
        return _guided("This is an app dependency (npm, pip, etc.), not an OS package. Update it in your project and rebuild the image.", names)
    if any(not PKG_RE.match(n) for n in names):
        return _guided("A package name looks unusual, so it is not applied automatically.", names)
    if any(fixed is None for _, fixed in pkgs.values()) or "no fix yet" in item.title or item.title.startswith("No fix"):
        return _guided("Some of these have no released fix yet. Upgrade what you can, then remove or accept the rest.", names)
    core = sorted(n for n in names if n in CORE)
    if core:
        return _guided(f"{', '.join(core)} is a core system library. Upgrade it in a test environment first.", names)
    jumps = sorted(n for n, (inst, fixed) in pkgs.items() if inst and _major(inst) != _major(fixed))
    if jumps:
        return _guided(f"{', '.join(jumps)} would jump to a new major version, which can break the app. Test it first.", names)
    return {"mode": "auto", "reason": "Safe: same-major package upgrade with a released fix. We build a patched copy and rescan it; "
            "your running system is not touched.", "packages": sorted(names), "image": images[0]}


def patched_tag(image: str) -> str:
    base = image.split(":", 1)[0]
    return f"{base}:redforge-patched"


EOL_MARKER = "/etc/redforge-eol-archive"


def dockerfile(image: str, packages) -> str:
    pk = " ".join(sorted(packages))
    eol = (
        "if grep -qE 'jessie|stretch|buster' /etc/os-release 2>/dev/null; then "
        "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do [ -f \"$f\" ] || continue; "
        "sed -i -e 's|deb.debian.org|archive.debian.org|g' "
        "-e 's|^deb http://security.debian.org[^ ]* \\([a-z]*\\)/updates main.*|deb http://archive.debian.org/debian-security \\1/updates main|' "
        "-e '/-updates main/d' \"$f\"; done; "
        "echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99redforge; "
        f"touch {EOL_MARKER}; "
        "APT_OPTS='-o Acquire::AllowInsecureRepositories=true -o Acquire::AllowDowngradeToInsecureRepositories=true'; "
        "INSTALL_OPTS='--allow-unauthenticated'; fi; "
    )
    return (f"FROM {image}\nUSER root\n"
            "RUN set -e; APT_OPTS=''; INSTALL_OPTS=''; " + eol +
            "if command -v apt-get >/dev/null 2>&1; then apt-get $APT_OPTS update && "
            f"apt-get $APT_OPTS install -y $INSTALL_OPTS --only-upgrade {pk} && "
            "rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99redforge; "
            f"elif command -v apk >/dev/null 2>&1; then apk upgrade --no-cache {pk}; "
            "else echo 'unsupported base image' >&2; exit 1; fi\n")


def _tail(text: str, lines: int = 6, width: int = 160) -> str:
    keep = [ln[:width] for ln in (text or "").strip().splitlines() if ln.strip()][-lines:]
    return " | ".join(keep)


def _remaining(scan_json: str, packages, cves) -> list:
    data = json.loads(scan_json or "{}")
    left = set()
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if v.get("PkgName") in packages and (not cves or v.get("VulnerabilityID") in cves) and v.get("FixedVersion"):
                left.add(v["VulnerabilityID"])
    return sorted(left)


def apply_fix(item, run=subprocess.run, which=shutil.which) -> dict:
    """Build a patched image for an auto-fixable item and rescan it. Never deploys. Never raises for tool errors."""
    c = classify(item)
    base = {"fix_id": item.id, "title": item.title, "mode": c["mode"], "image": c["image"]}
    if c["mode"] != "auto":
        return {**base, "status": "skipped", "detail": c["reason"]}
    if not which("docker"):
        return {**base, "status": "failed", "detail": "Docker is not installed or not on PATH."}
    tag = patched_tag(c["image"])
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "Dockerfile").write_text(dockerfile(c["image"], c["packages"]), encoding="utf-8")
        build = run(["docker", "build", "-t", tag, tmp], capture_output=True, text=True, timeout=1800)
    if build.returncode != 0:
        return {**base, "status": "failed", "patched_image": None,
                "detail": "Build failed (the base image's package sources may be retired). Fix by hand using the steps. " +
                          _tail(build.stderr)}
    eol = run(["docker", "run", "--rm", "--entrypoint", "test", tag, "-f", EOL_MARKER], capture_output=True, text=True, timeout=120)
    note = (" NOTE: this base image is end-of-life, so its packages came from Debian's archive and were installed WITHOUT "
            "a valid signature check (the archive's signing keys have expired). Use it for a lab, and move to a supported "
            "base image for production." if eol.returncode == 0 else "")
    if not which("trivy"):
        return {**base, "status": "built_not_verified", "patched_image": tag,
                "detail": f"Built {tag}. Trivy is not installed here, so run: trivy image {tag}" + note}
    scan = run(["trivy", "image", "--format", "json", "--quiet", tag], capture_output=True, text=True, timeout=1800)
    if scan.returncode != 0:
        return {**base, "status": "built_not_verified", "patched_image": tag,
                "detail": f"Built {tag} but the rescan failed. Run: trivy image {tag}" + note}
    left = _remaining(scan.stdout, set(c["packages"]), set(item.cves))
    if left:
        return {**base, "status": "built_partial", "patched_image": tag, "remaining": left,
                "detail": f"Built {tag}. {len(left)} issues with a fix are still present; review them by hand." + note}
    return {**base, "status": "built_and_verified", "patched_image": tag, "remaining": [],
            "detail": f"Built {tag}; rescan shows the fixed issues are gone. Test it, then deploy it yourself." + note}


# ---------------------------------------------------------------------------------------------------------------
# Deploy: swap ONE running container for its patched image, health-check it, roll back automatically on failure.
# ---------------------------------------------------------------------------------------------------------------
import time
import urllib.request

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,62}$")
BACKUP_SUFFIX = "-redforge-old"


def _docker_json(run, args):
    r = run(["docker", *args], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or "docker command failed").strip()[-200:])
    return json.loads(r.stdout)[0]


def _run_args(name, tag, c, img_cfg):
    """Rebuild the `docker run` arguments from the old container. Returns (args, None) or (None, why_not)."""
    cfg, host = c.get("Config") or {}, c.get("HostConfig") or {}
    if host.get("Privileged") or host.get("Devices") or host.get("CapAdd") or host.get("PidMode") or host.get("UsernsMode"):
        return None, "The container uses privileged or special host settings that are not copied automatically."
    if (cfg.get("Entrypoint") or None) != (img_cfg.get("Entrypoint") or None):
        return None, "The container overrides the image entrypoint, which is not copied automatically."
    args = ["run", "-d", "--name", name]
    policy = (host.get("RestartPolicy") or {}).get("Name") or ""
    if policy and policy != "no":
        args += ["--restart", policy]
    net = host.get("NetworkMode") or "default"
    if net not in ("default", "bridge"):
        args += ["--network", net]
    for e in cfg.get("Env") or []:
        args += ["-e", e]
    for cport, binds in (host.get("PortBindings") or {}).items():
        for b in binds or []:
            ip, hp = b.get("HostIp") or "", b.get("HostPort") or ""
            args += ["-p", f"{ip + ':' if ip else ''}{hp}:{cport}"]
    for m in c.get("Mounts") or []:
        if m.get("Type") not in ("bind", "volume"):
            return None, "The container has a mount type that is not copied automatically."
        src = m.get("Source") if m.get("Type") == "bind" else m.get("Name")
        args += ["-v", f"{src}:{m.get('Destination')}" + ("" if m.get("RW", True) else ":ro")]
    args.append(tag)
    if (cfg.get("Cmd") or None) != (img_cfg.get("Cmd") or None):
        args += list(cfg.get("Cmd") or [])
    return args, None


def _probe(url):
    try:
        if not url.startswith(("http://", "https://")):
            return False
        with urllib.request.urlopen(url, timeout=5) as r:  # nosec B310  # noqa: S310 (scheme checked above)
            return 200 <= r.status < 400
    except Exception:
        return False


def _healthy(run, name, health_url, probe, sleep, tries=15, wait=2.0):
    for _ in range(tries):
        sleep(wait)
        st = run(["docker", "inspect", "--format", "{{.State.Running}} {{.State.Restarting}}", name],
                 capture_output=True, text=True, timeout=30)
        up = st.returncode == 0 and st.stdout.strip() == "true false"
        if up and (not health_url or probe(health_url)):
            return True
    return False


def deploy_fix(report, container, health_url=None, run=subprocess.run, probe=_probe, sleep=time.sleep) -> dict:
    """Replace `container` with its patched image (report comes from apply_fix). Keeps the old one stopped as backup."""
    base = {"fix_id": report.get("fix_id"), "container": container}
    tag = report.get("patched_image")
    if report.get("status") not in ("built_and_verified", "built_not_verified") or not tag:
        return {**base, "status": "refused", "detail": "Only a patched image that built (and was not found to still be vulnerable) can be deployed."}
    if not NAME_RE.match(container or ""):
        return {**base, "status": "refused", "detail": "Container name looks invalid."}
    if health_url and not health_url.startswith(("http://", "https://")):
        return {**base, "status": "refused", "detail": "Health URL must start with http:// or https://."}
    backup = container + BACKUP_SUFFIX
    try:
        old = _docker_json(run, ["inspect", container])
        img_cfg = _docker_json(run, ["image", "inspect", tag]).get("Config") or {}
    except Exception as exc:  # noqa: BLE001
        return {**base, "status": "refused", "detail": f"Could not inspect the container or patched image: {exc}"}
    if (old.get("Config") or {}).get("Image") != report.get("image"):
        return {**base, "status": "refused",
                "detail": f"Container runs {(old.get('Config') or {}).get('Image')}, not {report.get('image')}. Wrong container."}
    args, why = _run_args(container, tag, old, img_cfg)
    if why:
        return {**base, "status": "refused", "detail": why + " Deploy it by hand."}

    def ok(cmd):
        return run(["docker", *cmd], capture_output=True, text=True, timeout=300).returncode == 0

    def rollback(reason):
        ok(["rm", "-f", container])
        restored = ok(["rename", backup, container]) and ok(["start", container])
        return {**base, "status": "rolled_back" if restored else "rollback_failed",
                "detail": reason + (" The original container was restored." if restored else
                                    f" AUTOMATIC ROLLBACK FAILED. Run: docker rename {backup} {container} ; docker start {container}")}

    if not ok(["rename", container, backup]) or not ok(["stop", backup]):
        ok(["rename", backup, container])
        return {**base, "status": "refused", "detail": "Could not stop the original container, so nothing was changed."}
    if not ok(args):
        return rollback("The patched container would not start.")
    if not _healthy(run, container, health_url, probe, sleep):
        return rollback("The patched container did not pass its health check.")
    return {**base, "status": "deployed", "patched_image": tag,
            "detail": f"{container} now runs {tag} and is healthy. The old one is kept stopped as {backup}; "
                      f"remove it with `docker rm {backup}` once you are happy."}
