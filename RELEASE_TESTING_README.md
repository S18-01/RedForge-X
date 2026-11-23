# RedForge X: consolidated release testing

This is a non-destructive additive patch based on the uploaded Git archive (commit e0ef753) plus the subsequent corrected lint files. Your local repository has newer commit 04d6db1, so **do not overwrite your existing application source**. The patch contains only new files.

## Install

Extract the ZIP at the RedForge X repository root, retaining paths. Run from the project root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_release_checks.ps1
```

This runs Python tests, static security review, ESLint, Next.js build, installs the Playwright runner without saving dependencies, downloads Chromium, and runs browser tests. Playwright starts a separate Next.js dev server on localhost:3107. A running backend at localhost:8000 is recommended to avoid server-side fetch fallbacks; the browser tests mock only enterprise action requests. Docker Postgres may be needed by existing tests.

## What is and is not verified

- Browser checks exercise enterprise controls, validation, mocked response rendering, error handling, and unknown proxy operation rejection.
- Mocked responses **do not** verify live enterprise API correctness, external identity, or actual attack-path visualization interactions.
- The static security gate checks several important configuration invariants but is not a vulnerability assessment.
- Browser tests and complete suite were not executed in the package-generation environment. Your local results are authoritative.
- The frontend proxy uses a server-side API key but does not authenticate individual browser users. The production proxy guard is a stopgap, not an identity solution.
- The dashboard has hardcoded localhost backend fetch URLs. These need deliberate configuration before remote deployment.
- Keep repository private and do not enable REDFORGE_ALLOW_UNAUTHENTICATED_PROXY on an Internet-exposed deployment.

## After passing

Inspect `git status`, commit only intended test files, and retain Playwright reports as local test evidence. Do not publish `.env`, API keys, database passwords, or real scan results.
