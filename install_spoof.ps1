<#
.SYNOPSIS
    Installs the SMBIOS spoofer so the machine presents a fake ordinary-PC
    identity to everything that reads the firmware table - AND to WMI.

.DESCRIPTION
    Two halves, both driven by the old=>new pairs in smbspoof.txt:

      1. Firmware table. Copies spoof_watch.exe / smbspoof.dll / smbspoof.txt to
         C:\ProgramData\CamBridge and registers spoof_watch.exe to run as SYSTEM
         at startup and at logon. The watcher injects smbspoof.dll into every
         WmiPrvSE.exe (ONLY those - some svchosts host critical services and
         injecting into them can bugcheck the machine); the DLL inline-hooks
         NtQuerySystemInformation and rewrites the SMBIOS strings it returns,
         so GetSystemFirmwareTable callers in an injected process see the
         fake identity.

      2. WMI / registry. WMI's Win32_BIOS / Win32_ComputerSystem do NOT read the
         firmware table - cimwin32 returns the SMBIOS cache the kernel publishes
         under HKLM\HARDWARE\DESCRIPTION\System\BIOS and
         HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation. This script
         applies the SAME pairs to those registry values (and the OEMInformation
         shown in "About this PC"), so WMI agrees with the firmware table.
         HKLM\HARDWARE is rebuilt at every boot, so a companion startup task
         re-applies the registry half automatically. A newborn WmiPrvSE also
         reads the raw firmware table once, so the watcher's injection path is
         stripped to the bare minimum to win that spawn race.

    The original registry values are saved to spoof_backup.json; -Remove puts
    them back. A watcher is used instead of an IFEO "Debugger" because IFEO
    breaks WMI's COM activation of its own provider host.

    Run elevated. Undo with -Remove.

.EXAMPLE
    .\install_spoof.ps1
    .\install_spoof.ps1 -Remove
    .\install_spoof.ps1 -NoRegistry      # firmware table only
#>
[CmdletBinding()]
param(
    [Parameter()][switch]$Remove,
    [Parameter()][switch]$NoRegistry,
    # internal: just (re)apply the registry identity and exit - used by the
    # companion startup task, which must redo it after every boot because
    # HKLM\HARDWARE is rebuilt from SMBIOS at boot.
    [Parameter()][switch]$ApplyRegistry
)

$ErrorActionPreference = 'Stop'
$dest = 'C:\ProgramData\CamBridge'
$taskName = 'WmiPrvSe Spoof'
$regTaskName = 'SMBIOS Spoof Registry'
$backupFile = Join-Path $PSScriptRoot 'spoof_backup.json'
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\WmiPrvSE.exe'

# the SMBIOS cache WMI actually reads (see .DESCRIPTION)
$biosKey    = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
$sysDescKey = 'HKLM:\HARDWARE\DESCRIPTION\System'          # parent of BIOS - see SystemBiosVersion below
$sysInfoKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'
$oemKey     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OEMInformation'
$hwCfgRoot  = 'HKLM:\SYSTEM\HardwareConfig'               # THE source cimwin32 reads (Current + GUID snapshots)
$biosNames    = @('SystemManufacturer','SystemProductName','SystemFamily','SystemSKU',
                  'BaseBoardManufacturer','BaseBoardProduct','BIOSVendor','BIOSVersion','BIOSReleaseDate')
$sysInfoNames = @('SystemManufacturer','SystemProductName')
$oemNames     = @('Manufacturer','Model')
$oemSrc       = @{ Manufacturer = 'SystemManufacturer'; Model = 'SystemProductName' }

function Get-RegValue($key, $name) {
    try { return (Get-ItemProperty -Path $key -Name $name -ErrorAction Stop).$name } catch { return $null }
}

function Get-Pairs {
    $pairs = @()
    $cfg = Join-Path $PSScriptRoot 'smbspoof.txt'
    if (-not (Test-Path $cfg)) { return $pairs }
    foreach ($line in Get-Content $cfg) {
        if ($line -match '^\s*#') { continue }
        $i = $line.IndexOf('=>')
        if ($i -lt 0) { continue }
        $old = $line.Substring(0, $i).Trim()
        $new = $line.Substring($i + 2).Trim()
        if ($old) { $pairs += [pscustomobject]@{ old = $old; new = $new } }
    }
    return $pairs
}

# apply the old=>new pairs to a string exactly like smbspoof.dll does to the
# firmware table (in file order, so 'm7i-flex.large' is replaced before 'm7i-flex')
function Use-Pairs([string]$value, $pairs) {
    if (-not $value) { return $value }
    foreach ($p in $pairs) { if ($value.Contains($p.old)) { $value = $value.Replace($p.old, $p.new) } }
    return $value
}

function Invoke-ApplyRegistry {
    $pairs = Get-Pairs
    if (-not $pairs.Count) { Write-Warning 'smbspoof.txt has no old=>new pairs - registry left alone.'; return }
    foreach ($n in $biosNames) {
        $v = Get-RegValue $biosKey $n
        if ($null -ne $v) {
            $nv = Use-Pairs $v $pairs
            if ($nv -ne $v) {
                Set-ItemProperty -Path $biosKey -Name $n -Value $nv
                Write-Host "  BIOS $n : '$v' -> '$nv'"
            }
        }
    }
    foreach ($n in $sysInfoNames) {
        $v = Get-RegValue $sysInfoKey $n
        if ($null -ne $v) {
            $nv = Use-Pairs $v $pairs
            if ($nv -ne $v) {
                Set-ItemProperty -Path $sysInfoKey -Name $n -Value $nv
                Write-Host "  SystemInformation $n : '$v' -> '$nv'"
            }
        }
    }
    # SystemBiosVersion is a REG_MULTI_SZ under the System key itself (not the
    # BIOS subkey) and holds the real BIOS vendor/version strings - WMI reads it.
    # Apply the pairs per element and write it back as a multi-string.
    $sbv = Get-RegValue $sysDescKey 'SystemBiosVersion'
    if ($null -ne $sbv) {
        $new = @($sbv | ForEach-Object { Use-Pairs ([string]$_) $pairs })
        if (($new -join '|') -ne (@($sbv) -join '|')) {
            New-ItemProperty -Path $sysDescKey -Name 'SystemBiosVersion' -PropertyType MultiString -Value $new -Force | Out-Null
            Write-Host "  System SystemBiosVersion : '$(@($sbv) -join ' | ')' -> '$($new -join ' | ')'"
        }
    }
    # HKLM\SYSTEM\HardwareConfig - THE source WMI (cimwin32) actually reads
    # (found 2026-11-28 after the HKLM\HARDWARE edits changed nothing). 'Current'
    # plus a GUID snapshot key hold the full identity table; it persists across
    # reboots, which is why the HKLM\HARDWARE-only disguise never showed in WMI.
    foreach ($sub in (Get-ChildItem $hwCfgRoot -ErrorAction SilentlyContinue)) {
        $k = $sub.PSPath
        foreach ($n in ($biosNames + 'SystemVersion')) {
            $v = Get-RegValue $k $n
            if ($null -ne $v -and $v -is [string]) {
                $nv = Use-Pairs $v $pairs
                if ($nv -ne $v) {
                    Set-ItemProperty -Path $k -Name $n -Value $nv
                    Write-Host "  HardwareConfig $($sub.PSChildName) $n : '$v' -> '$nv'"
                }
            }
        }
        $sbv2 = Get-RegValue $k 'SystemBiosVersion'
        if ($null -ne $sbv2) {
            $new2 = @($sbv2 | ForEach-Object { Use-Pairs ([string]$_) $pairs })
            if (($new2 -join '|') -ne (@($sbv2) -join '|')) {
                New-ItemProperty -Path $k -Name 'SystemBiosVersion' -PropertyType MultiString -Value $new2 -Force | Out-Null
                Write-Host "  HardwareConfig $($sub.PSChildName) SystemBiosVersion : '$(@($sbv2) -join ' | ')' -> '$($new2 -join ' | ')'"
            }
        }
        # ComputerIds hold concatenated identity strings
        $idsPath = "$k\ComputerIds"
        if (Test-Path $idsPath) {
            foreach ($vn in (Get-Item $idsPath).Property) {
                $v = Get-RegValue $idsPath $vn
                if ($null -ne $v -and $v -is [string]) {
                    $nv = Use-Pairs $v $pairs
                    if ($nv -ne $v) { Set-ItemProperty -Path $idsPath -Name $vn -Value $nv }
                }
            }
        }
    }
    if (-not (Test-Path $oemKey)) { New-Item -Path $oemKey -Force | Out-Null }
    foreach ($n in $oemNames) {
        $v = Get-RegValue $oemKey $n
        if ($null -eq $v) { $v = Get-RegValue $sysInfoKey $oemSrc[$n] }   # fall back to the (now spoofed) system info
        if ($null -ne $v) {
            $nv = Use-Pairs $v $pairs
            if ($nv -ne (Get-RegValue $oemKey $n)) { Set-ItemProperty -Path $oemKey -Name $n -Value $nv }
        }
    }
    # make WMI re-read it now instead of at the next reboot
    try { Restart-Service Winmgmt -Force -ErrorAction Stop } catch { }
}

$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$elev = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole(
    [System.Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $elev) { Write-Error 'Run this from an elevated PowerShell.'; exit 1 }

if ($ApplyRegistry) {                    # companion task: redo the registry half only
    Invoke-ApplyRegistry
    # boot verification - the whole point of the reboot test. WMI may still be
    # finishing startup, so retry; then record what WMI now reports.
    $res = @("=== boot verification $(Get-Date) ===")
    for ($try = 1; $try -le 12; $try++) {
        try {
            $b = Get-CimInstance Win32_BIOS -ErrorAction Stop
            $c = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
            $res += "Win32_BIOS         : $($b.Manufacturer) / $($b.SMBIOSBIOSVersion)"
            $res += "Win32_ComputerSystem: $($c.Manufacturer) / $($c.Model)"
            break
        } catch { Start-Sleep -Seconds 5 }
    }
    if ($res.Count -eq 1) { $res += 'WMI did not respond during boot verification' }
    $res | Set-Content -Path (Join-Path $PSScriptRoot 'boot_result.txt') -Encoding UTF8
    exit 0
}

if ($Remove) {
    foreach ($t in $taskName, $regTaskName) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $t -Confirm:$false
        }
    }
    Get-Process spoof_watch -ErrorAction SilentlyContinue | Stop-Process -Force
    Remove-Item $ifeo -Recurse -ErrorAction SilentlyContinue   # the IFEO Debugger install

    if (Test-Path $backupFile) {           # put the SMBIOS-cache registry back
        $b = Get-Content $backupFile -Raw | ConvertFrom-Json
        foreach ($n in $biosNames) {
            if ($null -ne $b.bios.$n) { Set-ItemProperty -Path $biosKey -Name $n -Value $b.bios.$n }
            else { Remove-ItemProperty -Path $biosKey -Name $n -ErrorAction SilentlyContinue }
        }
        foreach ($n in $sysInfoNames) {
            if ($null -ne $b.sysinfo.$n) { Set-ItemProperty -Path $sysInfoKey -Name $n -Value $b.sysinfo.$n }
            else { Remove-ItemProperty -Path $sysInfoKey -Name $n -ErrorAction SilentlyContinue }
        }
        if ($b.sysdesc -and $null -ne $b.sysdesc.SystemBiosVersion) {
            New-ItemProperty -Path $sysDescKey -Name 'SystemBiosVersion' -PropertyType MultiString -Value $b.sysdesc.SystemBiosVersion -Force | Out-Null
        }
        if (Test-Path $oemKey) {
            foreach ($n in $oemNames) {
                if ($null -ne $b.oem.$n) { Set-ItemProperty -Path $oemKey -Name $n -Value $b.oem.$n }
                else { Remove-ItemProperty -Path $oemKey -Name $n -ErrorAction SilentlyContinue }
            }
            if ($b.createdOemKey) { Remove-Item -Path $oemKey -Force -ErrorAction SilentlyContinue }
        }
        try { Restart-Service Winmgmt -Force -ErrorAction Stop } catch { }
        Write-Host 'Registry identity restored.'
    }
    Write-Host 'Removed. Restart WmiPrvSE (or reboot) to fully un-spoof.'
    exit 0
}

# stop anything that currently holds the files (watcher + provider hosts).
# spoof_host too: a lingering instance holds the file, the copy below then
# fails, and start_lockdown.ps1 silently launches LDB WITHOUT the at-launch
# injection - which loses the VM-check race (seen 2026-11-29).
Get-Process spoof_watch, spoof_host, WmiPrvSE -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 600

New-Item -ItemType Directory -Force -Path $dest | Out-Null
# let the watcher / injected DLL (runs as NETWORK SERVICE) read the config and write logs
icacls $dest /grant '*S-1-5-11:(OI)(CI)M' /T | Out-Null

# The DLL is copied under a UNIQUE name: a DLL mapped into an already-running
# process (there are ~80 svchosts holding it) cannot be overwritten or deleted,
# so a fixed filename silently stays stale. The tools read smbspoof.name.
$dllName = 'smbspoof-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.dll'
Copy-Item (Join-Path $PSScriptRoot 'smbspoof.dll') (Join-Path $dest $dllName) -Force -ErrorAction Stop
Set-Content -Path (Join-Path $dest 'smbspoof.name') -Value $dllName -Encoding ASCII

foreach ($f in 'spoof_watch.exe', 'spoof_host.exe', 'smbspoof.txt') {
    $srcF = Join-Path $PSScriptRoot $f
    $dstF = Join-Path $dest $f
    $ok = $false
    for ($i = 0; $i -lt 10; $i++) {
        try {
            # IMPORTANT: a DLL that is currently mapped into any process cannot be
            # overwritten, but it CAN be deleted (the loader allows delete-share).
            if (Test-Path $dstF) { Remove-Item $dstF -Force -ErrorAction Stop }
            Start-Sleep -Milliseconds 150
            Copy-Item $srcF $dstF -Force -ErrorAction Stop
            $ok = $true
            break
        } catch { Start-Sleep -Milliseconds 400 }
    }
    if (-not (Test-Path $srcF)) {
        Write-Warning "source $f is MISSING from the repo checkout - run: git checkout -- $f"
    } elseif (-not $ok) {
        Write-Warning "could not update $f - still held by a running process"
    } elseif ((Get-Item $dstF).Length -ne (Get-Item $srcF).Length) {
        Write-Warning "$f appears stale after copy (size mismatch)"
    }
}

# --- registry half: save the real values once, then apply the pairs ----------
if (-not $NoRegistry) {
    if (-not (Test-Path $backupFile)) {
        $backup = [ordered]@{ bios = @{}; sysinfo = @{}; sysdesc = @{}; oem = @{}; createdOemKey = -not (Test-Path $oemKey) }
        foreach ($n in $biosNames)    { $backup.bios[$n]    = Get-RegValue $biosKey    $n }
        foreach ($n in $sysInfoNames) { $backup.sysinfo[$n] = Get-RegValue $sysInfoKey $n }
        $backup.sysdesc['SystemBiosVersion'] = Get-RegValue $sysDescKey 'SystemBiosVersion'
        foreach ($n in $oemNames)     { $backup.oem[$n]     = Get-RegValue $oemKey     $n }
        $backup | ConvertTo-Json -Depth 4 | Set-Content -Path $backupFile -Encoding UTF8
        Write-Host "Saved real registry identity to $backupFile (restored by -Remove)."
    }
    Invoke-ApplyRegistry

    # Device ENUM sweep: the PnP tree stores the real disk / network / device
    # names ("Amazon Elastic B...", "Amazon EC2 <type>") that device
    # enumeration reports. Rewrite every string value matching the pairs; the
    # ENUM hive is persistent, so this survives reboots (unlike HKLM\HARDWARE).
    try {
        $pairs = Get-Pairs
        $stack = New-Object System.Collections.Stack
        $stack.Push('HKLM:\SYSTEM\CurrentControlSet\Enum')
        $stack.Push('HKLM:\SYSTEM\CurrentControlSet\Services')
        $nfix = 0
        while ($stack.Count -gt 0) {
            $k = $stack.Pop()
            foreach ($sub in (Get-ChildItem $k -ErrorAction SilentlyContinue)) { $stack.Push($sub.PSPath) }
            $item = Get-Item $k -ErrorAction SilentlyContinue
            if ($item) {
                foreach ($vn in $item.Property) {
                    $v = (Get-ItemProperty -Path $k -Name $vn -ErrorAction SilentlyContinue).$vn
                    if ($v -is [string] -and $v.Length -ge 4) {
                        $nv = Use-Pairs $v $pairs
                        if ($nv -ne $v) {
                            Set-ItemProperty -Path $k -Name $vn -Value $nv
                            $nfix++
                        }
                    }
                }
            }
        }
        if ($nfix -gt 0) { Write-Host "  Device ENUM: rewrote $nfix values" }
    } catch { Write-Warning "ENUM sweep failed: $($_.Exception.Message)" }
}

# WMI may need a moment after Invoke-ApplyRegistry's Winmgmt restart before the
# Task Scheduler cmdlets (which ride on WMI) will work - wait for it, briefly.
for ($i = 0; $i -lt 15; $i++) {
    try { $null = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; break } catch { Start-Sleep -Seconds 2 }
}

# IFEO "Debugger" for WmiPrvSE.exe was tried and REMOVED (2026-11-28): even
# with the NETWORK SERVICE permission fix, the STARTUPINFO pass-through and
# pure-memory hooks, a wrapped provider host never completes DCOM activation
# (WMI queries hang with CO_E_SERVER_EXEC_FAILURE) - the wrapper context
# itself breaks it. The watcher (which injects running hosts) is the only
# reliable mechanism. Keep this key absent.

$act  = New-ScheduledTaskAction -Execute "$dest\spoof_watch.exe" -WorkingDirectory $dest
$trg  = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn))
$set  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$prin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -Action $act -Trigger $trg -Settings $set -Principal $prin -Force | Out-Null
Start-ScheduledTask -TaskName $taskName

if (-not $NoRegistry) {
    # HKLM\HARDWARE is rebuilt from SMBIOS at every boot, so redo the registry
    # half at startup + logon (idempotent - the pairs only match the real strings).
    $rAct  = New-ScheduledTaskAction -Execute 'powershell.exe' `
             -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ApplyRegistry"
    $rPrin = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $regTaskName -Action $rAct -Trigger $trg -Settings $set -Principal $rPrin -Force | Out-Null
    Write-Host "Registry identity re-applied at every boot (task '$regTaskName')."
}
Start-Sleep -Seconds 3

Write-Host "Installed. Watcher is running and injecting WmiPrvSE hosts."
Write-Host ("  spy dll: {0} ({1} bytes)" -f $dllName, (Get-Item (Join-Path $dest $dllName)).Length)
Write-Host 'Verify:  Get-CimInstance Win32_BIOS     (Manufacturer should now be faked)'
Write-Host '         .\dump_smbios.ps1                 (raw table - run via spoof_host.exe for injected view)'
Write-Host 'Undo:    .\install_spoof.ps1 -Remove'
