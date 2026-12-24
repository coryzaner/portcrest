# Installs the Windows agent for Intune or a local administrator.
# The token is written to a file that only SYSTEM and Administrators can read, then deleted.
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$Token,
  [string]$CaFile = "",
  [string]$InstallDir = "$env:ProgramFiles\USB Control",
  [string]$DataDir = "$env:ProgramData\USB Control"
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
$source = Join-Path $PSScriptRoot "usbcontrol-agent.exe"
if (-not (Test-Path $source)) { throw "usbcontrol-agent.exe was not next to install.ps1." }
Copy-Item $source (Join-Path $InstallDir "usbcontrol-agent.exe") -Force
$exe = Join-Path $InstallDir "usbcontrol-agent.exe"
$tokenFile = Join-Path $DataDir "enroll.token"
Set-Content -Path $tokenFile -Value $Token -NoNewline
icacls $tokenFile /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
$enroll = @("--server", $Server, "--token-file", $tokenFile, "--data", $DataDir)
if ($CaFile) {
  Copy-Item $CaFile (Join-Path $DataDir "ca.crt") -Force
  $enroll += @("--ca", (Join-Path $DataDir "ca.crt"))
} else {
  $enroll += "--system-roots"
}
& $exe enroll @enroll
$code = $LASTEXITCODE
Remove-Item $tokenFile -Force -ErrorAction SilentlyContinue
Remove-Variable Token
if ($code -ne 0) { throw "Enrollment failed." }
$trust = if ($CaFile) { "--ca `"$DataDir\ca.crt`"" } else { "--system-roots" }
$run = "`"$exe`" run --server $Server $trust --data `"$DataDir`""
sc.exe create usbcontrol-agent binPath= $run start= auto DisplayName= "USB Control" | Out-Null
if ($LASTEXITCODE -ne 0) { sc.exe config usbcontrol-agent binPath= $run start= auto | Out-Null }
sc.exe failure usbcontrol-agent reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
$freshclam = Join-Path $env:ProgramFiles "ClamAV\freshclam.exe"
if (Test-Path $freshclam) {
  schtasks.exe /Create /TN "USB Control freshclam" /TR "`"$freshclam`"" /SC HOURLY /F | Out-Null
}
Start-Service usbcontrol-agent
