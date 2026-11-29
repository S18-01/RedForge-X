# Demo: from scan to a verified fix

One lab target, one scan, one alert, one fix, one rescan. Everything below was run on a DVWA container I own (`vulnerables/web-dvwa`).

## 1. Import the scan

Trivy image scan and a Nuclei scan, uploaded through `POST /api/scans/trivy` and `/api/scans/nuclei`. The result: **1,068 findings imported**, which become **1,029 unique findings** once the same issue seen twice is merged.

## 2. See what to fix first

The **Overview** and **Fix plan** tabs group those findings into **110 fixes** and rank them by risk removed per effort, so the first fix in the list is the one to do first.

## 3. See what is being exploited

The **Threat alerts** tab checks every CVE in the findings against CISA's Known Exploited Vulnerabilities catalog, public Metasploit modules and EPSS scores. On this lab data: **30 active threats, 6 of them on the CISA known-exploited list**, each linked to the fix that removes it. `scripts/daily_alerts.py` can run this daily and post the result to a Slack, Teams or similar webhook.

## 4. Fix what is safe, explain what is not

`python scripts/auto_fix.py` sorts the 110 fixes: **42 are eligible for automatic handling** (same-major package upgrade with a released fix, not a core library), **68 need a person** (no fix released yet, major-version jumps, libc and systemd, config or code changes). The manual ones show the reason, the steps and how to verify.

## 5. Apply, rescan, deploy

For the libxml2 upgrade:

1. `auto_fix.py --apply` built `vulnerables/web-dvwa:redforge-patched` (the original image untouched) and rescanned it with Trivy: **the fixed issues were gone**.
2. `auto_fix.py --apply --deploy --container dvwa-lab --health-url ...` renamed the old container to a backup name, stopped it, started the patched one with the same ports, and waited for the health check. If the health check had failed, it would have rolled back automatically.
3. `docker exec dvwa-lab dpkg-query -W libxml2` inside the running container then reported libxml2 version `...deb9u7`, the patched version.

The base image is Debian 9, which is end-of-life: its package archive has expired signing keys, so the packages were installed without a signature check. The tool says so in its result. Use that for labs, not production.

## 6. Speed

In a production build on the lab data (warm), the Overview tab loads in about 98 ms and the Findings tab in about 280 ms. The first request after a restart or a new upload is slower, because the engine recomputes once.

## Checked on two more lab targets

To see whether the parsers and safe-fix rules hold up beyond one image, I scanned two public images with Trivy (`bkimminich/juice-shop`, a deliberately vulnerable Node.js app, and `nginx:1.25`) and uploaded them into the demo stack. That stack also holds its own sample scans, so the totals are combined: **1,066 findings became 97 fixes**. Of the 50 highest-ranked fixes, **12 were automatic and 38 guided**.

It found two real bugs, both fixed:

1. Findings for Node.js packages were named "node.js" instead of the image, so the fix steps pointed at an image that doesn't exist. They are now named after the scanned image.
2. Some npm packages were marked as automatic fixes. The auto-fixer only upgrades operating-system packages, so it could not have fixed them. App dependencies (npm, pip and similar) are now always guided, with a note to update them in the project and rebuild.

Scans uploaded before the second fix need to be uploaded again to pick up the correct labels.

## What this does not claim

- It ranks findings using CVSS, known-exploitation data, confidence and exposure. It does not know your network, so it cannot show real attack paths.
- The demo stack uses small bundled sample scans and a small sample of exploit data; the numbers above are from the lab run, not the demo.
- Parsers and the safe-fix rules were tested on three lab targets so far.
- Auto-fix handles container-image package upgrades only and never deploys unless you ask for it.

Only scan and change systems you own or are authorized to test.
