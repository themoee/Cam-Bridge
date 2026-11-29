<#
.SYNOPSIS
    One-shot exam-day prep for the EC2 box - deploy latest spoofs + hide the
    remaining cloud tells. Run from an elevated PowerShell ON THE EC2 BOX (VNC).

.DESCRIPTION
    Does everything the ldb2.csv analysis called for, in order:

      1. git pull                 - latest smbspoof.dll / spoof_watch / pairs
      2. install_spoof.ps1         - redeploy watcher + DLL + registry + ENUM sweep
      3. Disables the Amazon-named services (AmazonSSMAgent, AWSLiteAgent, and
         any other *Amazon*/*AWS* service it finds). LDB can see service NAMES
         as key paths, which the value hooks don't cover.
      4. DNS hardening - the adapter's resolver is ip-172-31-x-2...compute.internal
         and its suffix is us-east-2.compute.internal; both are visible in LDB's
         own DNS traffic. Sets 1.1.1.1 / 8.8.8.8 and a neutral suffix.
      5. Greps the ProcMon dump (ldb_full.txt, if present) for any remaining
         Amazon strings under Enum\ or Services\ that our paste truncated.
      6. Optionally kills LockDown Browser and relaunches it via start_lockdown.ps1.

    Service startup types and DNS settings are saved to hardening_backup.json;
    .\prep_exam.ps1 -Revert puts them back after the exam.

.EXAMPLE
    .\prep_exam.ps1              # everything incl. relaunching LDB for a test
    .\prep_exam.ps1 -NoLDB       # prep only, you start LDB yourself later
    .\prep_exam.ps1 -NoPull       # skip the git pull (offline / already current)
    .\prep_exam.ps1 -Revert       # undo services + DNS hardening
#>
[CmdletBinding()]
param(
    [Parameter()][switch]$Revert,
    [Parameter()][switch]$NoPull,
    [Parameter()][switch]$NoLDB,
    # The SSM agent is what carries SSM-tunnel VNC access - disabling it
    # locked us out of the m7i box on 2026-11-29. Default now KEEPS SSM
    # running (the smbspoof pairs still rename it in values/heaps); pass
    # -DisableSsm only for the final exam run if you don't need the tunnel.
    [Parameter()][switch]$DisableSsm
)

$ErrorActionPreference = 'Stop'
$repo   = $PSScriptRoot
$stateF = Join-Path $repo 'hardening_backup.json'

$id   = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$elev = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole(
    [System.Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $elev) { Write-Error 'Run this from an elevated PowerShell (VNC into the box).'; exit 1 }

# --------------------------------------------------------------- revert path
if ($Revert) {
    if (-not (Test-Path $stateF)) { Write-Host 'Nothing to revert (no hardening_backup.json).'; exit 0 }
    $s = Get-Content $stateF -Raw | ConvertFrom-Json
    foreach ($name in $s.services.PSObject.Properties.Name) {
        $type = $s.services.$name
        try {
            Set-Service -Name $name -StartupType $type -ErrorAction Stop
            if ($type -ne 'Disabled') { Start-Service -Name $name -ErrorAction SilentlyContinue }
            Write-Host "  service $name -> $type (started)"
        } catch { Write-Warning "service $name : $($_.Exception.Message)" }
    }
    try {
        Set-DnsClientServerAddress -InterfaceAlias $s.dns.iface -ResetServerAddresses
        Set-DnsClient -InterfaceAlias $s.dns.iface -ConnectionSpecificSuffix $s.dns.suffix
        Write-Host "  DNS on $($s.dns.iface) back to DHCP (suffix '$($s.dns.suffix)')"
    } catch { Write-Warning "DNS revert: $($_.Exception.Message)" }
    Clear-DnsClientCache
    Write-Host 'Reverted. (The spoofing itself is undone by .\install_spoof.ps1 -Remove.)'
    exit 0
}

# ------------------------------------------------------------------- 1. pull
if (-not $NoPull) {
    Write-Host '=== git pull ===' -ForegroundColor Cyan
    git -C $repo pull --ff-only
    if ($LASTEXITCODE -ne 0) { Write-Warning 'git pull failed - continuing with what is checked out.' }
}

# -------------------------------------------------- 1.5 Defender exclusions
# spoof_host.exe kept VANISHING from the repo checkout because Defender
# quarantined it as PUA (an injector exe looks exactly like malware to it),
# which broke install and the LDB launch. Exclude our own dirs/processes,
# then restore any quarantined file BEFORE install_spoof needs it.
Write-Host '=== Windows Defender exclusions ===' -ForegroundColor Cyan
try {
    Add-MpPreference -ExclusionPath $repo, 'C:\ProgramData\CamBridge' -ErrorAction Stop
    Add-MpPreference -ExclusionProcess 'spoof_host.exe', 'spoof_watch.exe', 'cam-receiver.exe' -ErrorAction Stop
    Write-Host "  excluded paths : $repo, C:\ProgramData\CamBridge"
    Write-Host "  excluded procs : spoof_host.exe, spoof_watch.exe, cam-receiver.exe"
} catch { Write-Warning "  Defender exclusion failed: $($_.Exception.Message)" }
if (-not (Test-Path (Join-Path $repo 'spoof_host.exe'))) {
    git -C $repo checkout -- spoof_host.exe 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Host '  restored spoof_host.exe from git (Defender had quarantined it)' }
    else { Write-Warning '  could not restore spoof_host.exe via git' }
}

# ------------------------------------------------------- 2. redeploy spoofer
Write-Host '=== install_spoof.ps1 (watcher + DLL + registry + ENUM sweep) ===' -ForegroundColor Cyan
& (Join-Path $repo 'install_spoof.ps1')

# ------------------------------------------- 3. disable Amazon-named services
Write-Host '=== hiding Amazon-named services ===' -ForegroundColor Cyan
$awsSvcs = Get-Service |
    Where-Object { $_.Name -match '^(Amazon|AWS)' -or $_.DisplayName -match 'Amazon' } |
    Where-Object { $DisableSsm -or $_.Name -ne 'AmazonSSMAgent' }   # keep SSM = keep our tunnel
if (-not $DisableSsm) { Write-Host '  (AmazonSSMAgent left RUNNING - it carries the SSM tunnel; use -DisableSsm for the exam)' }
$state = @{ services = [ordered]@{}; dns = $null }
foreach ($s in $awsSvcs) {
    try {
        $state.services[$s.Name] = (Get-Service $s.Name).StartType
        Stop-Service  -Name $s.Name -Force -ErrorAction SilentlyContinue
        Set-Service   -Name $s.Name -StartupType Disabled
        Write-Host "  $($s.Name) ('$($s.DisplayName)') -> Disabled"
    } catch { Write-Warning "  $($s.Name) : $($_.Exception.Message)" }
}
if (-not $awsSvcs) { Write-Host '  (no Amazon/AWS services found - already clean?)' }

# ----------------------------------------------------------------- 4. DNS
Write-Host '=== DNS hardening (kill *.compute.internal / VPC resolver) ===' -ForegroundColor Cyan
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
         Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
         Sort-Object RouteMetric | Select-Object -First 1
if ($route) {
    $if     = $route.InterfaceAlias
    $cur    = Get-DnsClientServerAddress -InterfaceAlias $if -AddressFamily IPv4
    $suffix = (Get-DnsClient -InterfaceAlias $if).ConnectionSpecificSuffix
    $state.dns = @{ iface = $if; servers = $cur.ServerAddresses; suffix = $suffix }
    Write-Host "  adapter '$if': DNS $($cur.ServerAddresses -join ', ') suffix '$suffix'"
    Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses '1.1.1.1','8.8.8.8'
    Set-DnsClient -InterfaceAlias $if -ConnectionSpecificSuffix 'localdomain' -RegisterThisConnectionsAddress $false
    Clear-DnsClientCache
    Write-Host "  -> DNS 1.1.1.1, 8.8.8.8 / suffix 'localdomain' (old settings saved for -Revert)"
} else { Write-Warning '  could not find the default-route adapter - set DNS manually.' }

$state | ConvertTo-Json -Depth 4 | Set-Content -Path $stateF -Encoding UTF8

# ------------------------------------- 5. leftover Amazon strings in the dump
$dump = Join-Path $repo 'ldb_full.txt'
if (Test-Path $dump) {
    Write-Host '=== Amazon leftovers in the ProcMon dump (Enum/Services tail) ===' -ForegroundColor Cyan
    $hits = Select-String -Path $dump -Pattern 'Enum\\|Services\\' |
            Where-Object { $_.Line -match 'mazon|1D0F|EC2|ENA|awsnvme' }
    if ($hits) { $hits | ForEach-Object { Write-Host "  $($_.Line)" -ForegroundColor Yellow } }
    else      { Write-Host '  (none - the truncated Enum/Services section is clean)' }
} else { Write-Host '(no ldb_full.txt - skipping the leftover-string check)' }

# ------------------------------------------------------------- 6. LDB test
Write-Host '=== status ===' -ForegroundColor Cyan
# install_spoof restarts Winmgmt, and the fresh WmiPrvSE only reports the
# faked identity once the watcher has injected + heap-patched it. If we launch
# LDB before that, its very first WMI query sees "Amazon EC2 / m7i-flex.large"
# (seen 2026-11-29) - so WAIT until the disguise actually shows.
$okWmi = $false
for ($i = 0; $i -lt 20; $i++) {
    try {
        $b = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        if ($b.Manufacturer -match 'Dell') {
            Write-Host "  WMI reports: $($b.Manufacturer) / $($b.Model)  (ready after ~$($i * 2)s)"
            $okWmi = $true
            break
        }
        Write-Host "  WMI still reports: $($b.Manufacturer) / $($b.Model) - waiting for the watcher ..."
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $okWmi) {
    Write-Warning 'WMI is still reporting the REAL identity after 40s - LDB WILL likely flag the VM.'
    Write-Warning 'Check C:\ProgramData\CamBridge\spoof_watch.log and smbspoof.log, then re-run prep.'
}

# spoof_host.exe is the race-free launcher (injects smbspoof at creation).
# If its install copy failed (file held OR the repo copy is locally deleted -
# git pull never restores a local deletion, seen 2026-11-29), fix it here,
# or LDB starts un-injected and the VM check can run first.
$sh    = 'C:\ProgramData\CamBridge\spoof_host.exe'
$repoSh = Join-Path $repo 'spoof_host.exe'
if (-not (Test-Path $repoSh)) {
    Write-Warning 'spoof_host.exe missing from the repo checkout - restoring via git ...'
    git -C $repo checkout -- spoof_host.exe 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Warning "git checkout failed: $LASTEXITCODE" }
}
if (-not (Test-Path $sh) -and (Test-Path $repoSh)) {
    Write-Warning 'spoof_host.exe missing from ProgramData - restoring it from the repo.'
    Copy-Item $repoSh $sh -Force
}
if (-not (Test-Path $sh)) {
    Write-Warning 'spoof_host.exe STILL missing - LDB would launch un-injected.'
}

Write-Host '  After LDB starts, check C:\ProgramData\CamBridge\smbspoof.log for'
Write-Host '  "hidefiles=1" and "file hooks: ntcf=1 ntof=1 zwcf=1 zwof=1" (LDB process).'

if (-not $NoLDB) {
    if (-not $okWmi) {
        Write-Warning 'Skipping the LDB launch: WMI still shows the real identity - fix that first.'
    } elseif (-not (Test-Path $sh)) {
        Write-Warning 'Skipping the LDB launch: spoof_host.exe is missing - LDB would start un-injected.'
    } else {
        Write-Host '=== relaunching LockDown Browser (spoofed, SESSIONNAME=Console) ===' -ForegroundColor Cyan
        Get-Process LockDownBrowser, 'LockDown Browser' -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Seconds 2
        & (Join-Path $repo 'start_lockdown.ps1')
    }
} else {
    Write-Host 'LDB not launched (-NoLDB). Start it later with:  .\start_lockdown.ps1'
}
Write-Host ''
Write-Host 'Done. Undo the services+DNS with:  .\prep_exam.ps1 -Revert'

