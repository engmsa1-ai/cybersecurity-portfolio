# Read-only Windows endpoint posture snapshot.
# Run only on a device you own or are authorized to administer.
# This script queries local security posture; it does not change settings.
# Review output before sharing because OS/build details may be identifying.

$ErrorActionPreference = "SilentlyContinue"

Write-Output "=== Endpoint Security Posture (Read-only) ==="
Write-Output ("Timestamp: {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Write-Output ""

$os = Get-CimInstance Win32_OperatingSystem
Write-Output "[Operating System]"
Write-Output ("Caption: {0}" -f $os.Caption)
Write-Output ("Version: {0}" -f $os.Version)
Write-Output ("Build: {0}" -f $os.BuildNumber)
Write-Output ""

Write-Output "[Windows Firewall Profiles]"
Get-NetFirewallProfile |
  Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
  Format-Table -AutoSize

Write-Output "[Microsoft Defender Status]"
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  Get-MpComputerStatus |
    Select-Object AntivirusEnabled, RealTimeProtectionEnabled,
      BehaviorMonitorEnabled, IoavProtectionEnabled, AntivirusSignatureLastUpdated |
    Format-List
} else {
  Write-Output "Defender status cmdlet unavailable on this system."
}
Write-Output ""

Write-Output "[BitLocker Volume Protection]"
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
  Get-BitLockerVolume |
    Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod |
    Format-Table -AutoSize
} else {
  Write-Output "BitLocker cmdlet unavailable on this system."
}
Write-Output ""

Write-Output "[Pending reboot indicator]"
$rebootKeys = @(
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
)
$pending = $false
foreach ($key in $rebootKeys) {
  if (Test-Path $key) { $pending = $true }
}
Write-Output ("Pending reboot registry indicator: {0}" -f $pending)
Write-Output ""
Write-Output "Audit completed. No configuration was modified."
