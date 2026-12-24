# Installs the agent without Intune. Use this from an elevated prompt or a GPO startup script.
# Example:
#   powershell -File install-windows.ps1 -Server https://console.example -Token (Read-Host -AsSecureString | ConvertFrom-SecureString)
# Prefer passing -Token from a secret store. Do not commit a token next to this script.
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$Token,
  [string]$AgentExe = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $AgentExe) { $AgentExe = Join-Path $here "usbcontrol-agent.exe" }
if (-not (Test-Path $AgentExe)) { throw "Place usbcontrol-agent.exe next to this script, or pass -AgentExe." }
$bundle = Join-Path $env:TEMP ("usbcontrol-install-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Force -Path $bundle | Out-Null
Copy-Item $AgentExe (Join-Path $bundle "usbcontrol-agent.exe")
Copy-Item (Join-Path $here "intune\install.ps1") (Join-Path $bundle "install.ps1")
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $bundle "install.ps1") -Server $Server -Token $Token
$code = $LASTEXITCODE
Remove-Item $bundle -Recurse -Force
Remove-Variable Token
exit $code
