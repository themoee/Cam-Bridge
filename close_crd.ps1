# close_crd.ps1 - stop Chrome Remote Desktop completely (service + host
# process) so LockDown Browser stops flagging it. Run ELEVATED - the
# launcher one-liner in the README/chat handles the UAC prompt for you.
#
#   Start-Process powershell -Verb RunAs -ArgumentList `
#     '-NoProfile -ExecutionPolicy Bypass -File C:\Users\moise\Projects\cam-bridge\close_crd.ps1'
#
# To bring CRD back afterwards:
#   Get-Service * | Where-Object { $_.DisplayName -like '*Chrome Remote*' } | Start-Service

$ErrorActionPreference = 'SilentlyContinue'
Write-Host 'stopping Chrome Remote Desktop...'

# stop every service whose binary is remoting_host / CRD-related, by path or display name
Get-CimInstance Win32_Service |
    Where-Object { $_.PathName -like '*remoting_host*' -or $_.DisplayName -like '*Chrome Remote*' } |
    ForEach-Object {
        Write-Host "  stopping service: $($_.Name) ($($_.DisplayName))"
        Stop-Service $_.Name -Force
    }

# kill any stragglers (they run as SYSTEM, hence the elevation)
Stop-Process -Name remoting_host -Force
Start-Sleep -Seconds 1

$left = Get-Process remoting_host -ErrorAction SilentlyContinue
if ($left) {
    Write-Host "STILL RUNNING (pid $($left.Id)) - tell Cline" -ForegroundColor Red
} else {
    Write-Host 'remoting_host gone - OK' -ForegroundColor Green
}

Write-Host 'closing this window in 5 seconds...'
Start-Sleep -Seconds 5
