<#
.SYNOPSIS
    Simulates brute-force login attempts for SIEM detection testing.

.DESCRIPTION
    Generates multiple failed authentication events (Windows EID 4625)
    by attempting failed network logons in a loop.
    
    This is intended ONLY for use in an isolated lab environment.
    Run this on the Windows VM to trigger Wazuh rule 100002.

.NOTES
    Run as: PowerShell (standard user is fine — failures don't need elevation)
    Expected result: Wazuh alert fires after 5th failure within 2 minutes
#>

param(
    [int]$FailCount = 10,          # Number of failed attempts to generate
    [int]$DelaySeconds = 3,        # Delay between attempts (keep under 120s total)
    [string]$TargetHost = "127.0.0.1",
    [string]$FakeUsername = "pentestuser_$(Get-Random -Maximum 999)"
)

Write-Host "`n[*] Brute-Force Simulation — Lab Use Only" -ForegroundColor Cyan
Write-Host "[*] Target:    $TargetHost" -ForegroundColor Gray
Write-Host "[*] Username:  $FakeUsername" -ForegroundColor Gray
Write-Host "[*] Attempts:  $FailCount" -ForegroundColor Gray
Write-Host "[*] Interval:  ${DelaySeconds}s between attempts"
Write-Host ""

for ($i = 1; $i -le $FailCount; $i++) {

    # Use net use to attempt SMB authentication — generates EID 4625 on failure
    # /delete removes any cached connection first
    net use "\\$TargetHost\IPC$" /delete 2>$null | Out-Null

    $result = net use "\\$TargetHost\IPC$" /user:$FakeUsername "WrongPassword$(Get-Random)" 2>&1

    Write-Host "[Attempt $i/$FailCount] Auth failed — EID 4625 should be logged" -ForegroundColor Yellow

    # Clean up after each attempt
    net use "\\$TargetHost\IPC$" /delete 2>$null | Out-Null

    if ($i -lt $FailCount) {
        Start-Sleep -Seconds $DelaySeconds
    }
}

Write-Host ""
Write-Host "[+] Simulation complete. Check Wazuh dashboard for:" -ForegroundColor Green
Write-Host "    Rule 100001 — individual failures (level 5)"
Write-Host "    Rule 100002 — brute-force pattern (level 10)"
Write-Host ""
Write-Host "[*] Filter in dashboard: rule.id:100002" -ForegroundColor Gray
