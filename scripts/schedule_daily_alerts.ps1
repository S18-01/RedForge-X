# Sets up the daily threat check on Windows.
#   .\scripts\schedule_daily_alerts.ps1                       # asks for your Slack/Teams webhook, schedules 09:00 daily
#   .\scripts\schedule_daily_alerts.ps1 -Time "07:30"         # another time
#   .\scripts\schedule_daily_alerts.ps1 -Remove               # delete the schedule
# The webhook is stored as a per-user environment variable (REDFORGE_ALERT_WEBHOOK), never in the repo.
param([string]$Time = "09:00", [string]$TaskName = "RedForgeX-DailyAlerts", [switch]$Remove, [switch]$SkipWebhook)

if ($Remove) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; Write-Host "Removed $TaskName"; return }

$root = Split-Path -Parent $PSScriptRoot
$python = (Get-Command python -ErrorAction Stop).Source

if (-not $SkipWebhook) {
    $secure = Read-Host "Paste your Slack / Teams incoming-webhook URL (https://...)" -AsSecureString
    $url = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    if ($url -notmatch '^https://') { throw "The webhook must start with https://" }
    [Environment]::SetEnvironmentVariable("REDFORGE_ALERT_WEBHOOK", $url, "User")
    $env:REDFORGE_ALERT_WEBHOOK = $url
    Write-Host "Webhook saved for your Windows user. Sending a test message..."
    & $python "$root\scripts\daily_alerts.py" --test-webhook
}

# First run only remembers today's state, so you are not flooded with everything you already know about.
if (-not (Test-Path "$root\alert_state.json")) {
    Push-Location $root; & $python scripts\daily_alerts.py --baseline; Pop-Location
}

$log = "$root\alert_job.log"
$cmd = "Set-Location '$root'; & '$python' scripts\daily_alerts.py *>> '$log'"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"$cmd`""
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Host "Scheduled '$TaskName' daily at $Time. Output goes to $log"
Write-Host "Needs: the database container running, and this computer on at that time (it runs when it next wakes if missed)."
