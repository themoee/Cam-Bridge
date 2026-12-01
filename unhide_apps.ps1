# unhide_apps.ps1 - EMERGENCY PANIC BUTTON.
# If app windows ever lose their taskbar buttons / feel invisible (a stale
# ldb_unlock stealth session did it), run this: it strips the
# WS_EX_TOOLWINDOW style from every visible, titled, un-owned window,
# which puts every app back in the taskbar and Alt+Tab. Harmless to run
# anytime. No admin needed.

$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public class Unhide {
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
    public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern int SetWindowLong(IntPtr h, int i, int v);
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr h, uint cmd);
}
'@
Add-Type -TypeDefinition $src

$fixed = @()
$cb = {
    param($h, $l)
    $sb = New-Object System.Text.StringBuilder 256
    [Unhide]::GetWindowText($h, $sb, 256) | Out-Null
    if ([Unhide]::IsWindowVisible($h) -and $sb.Length -gt 0 -and
        [Unhide]::GetWindow($h, 4) -eq [IntPtr]::Zero) {   # GW_OWNER = 4
        $ex = [Unhide]::GetWindowLong($h, -20)             # GWL_EXSTYLE
        if ($ex -band 0x80) {                              # WS_EX_TOOLWINDOW
            [Unhide]::SetWindowLong($h, -20, $ex -band (-bnot 0x80)) | Out-Null
            $script:fixed += $sb.ToString()
        }
    }
    return $true
}
[Unhide]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null

if ($fixed.Count) {
    Write-Host "restored $($fixed.Count) windows:" -ForegroundColor Green
    $fixed | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host "nothing to restore - all windows already visible" -ForegroundColor Green
}
Write-Host "also check for a running unlocker console (its X button is the off switch):"
Get-Process ldb_unlock* -ErrorAction SilentlyContinue |
    Select-Object Name, Id | Format-Table
