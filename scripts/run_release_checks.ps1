$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
function Check($label, $exe, [string[]]$arguments) {
  Write-Host "`n=== $label ===" -ForegroundColor Cyan
  & $exe @arguments
  if ($LASTEXITCODE -ne 0) { throw "$label FAILED (exit $LASTEXITCODE)" }
}
$python = '.\.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw 'Python venv missing: .venv\Scripts\python.exe' }
Check 'Python regression suite' $python @('-m','pytest','-q')
Check 'Static release security review' $python @('scripts/release_security_review.py')
Check 'Frontend lint' 'npm.cmd' @('--prefix','frontend','run','lint')
Check 'Frontend production build' 'npm.cmd' @('--prefix','frontend','run','build')
if (-not (Test-Path 'frontend\node_modules\@playwright\test')) {
  Write-Host 'Installing Playwright test runner locally (not modifying package manifest)...'
  Push-Location frontend
  try { npm.cmd install --no-save --package-lock=false '@playwright/test'; if ($LASTEXITCODE -ne 0) { throw 'Playwright package install failed' } }
  finally { Pop-Location }
}
Push-Location frontend
try {
  Check 'Install Chromium for Playwright' 'npx.cmd' @('playwright','install','chromium')
  Check 'Browser E2E (Chromium)' 'npx.cmd' @('playwright','test','--config=playwright.config.ts')
} finally { Pop-Location }
Write-Host "`nALL EXECUTED RELEASE CHECKS PASSED" -ForegroundColor Green
Write-Host 'NOTE: external identity provider and public deployment review remain unverified.' -ForegroundColor Yellow
