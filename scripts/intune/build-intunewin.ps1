# Builds a Win32 .intunewin on Windows. Requires Microsoft's IntuneWinAppUtil.exe
# and a usbcontrol-agent.exe you built on Windows. The enrollment token is not packaged.
param(
  [Parameter(Mandatory = $true)][string]$AgentExe,
  [string]$IntuneWinAppUtil = ".\IntuneWinAppUtil.exe",
  [string]$Output = ".\out"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $AgentExe)) { throw "Build usbcontrol-agent.exe first and pass -AgentExe." }
if (-not (Test-Path $IntuneWinAppUtil)) { throw "Download IntuneWinAppUtil.exe from Microsoft and pass -IntuneWinAppUtil." }
$stage = Join-Path $env:TEMP ("usbcontrol-intune-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Force -Path $stage, $Output | Out-Null
Copy-Item $AgentExe (Join-Path $stage "usbcontrol-agent.exe")
Copy-Item (Join-Path $PSScriptRoot "install.ps1") $stage
Copy-Item (Join-Path $PSScriptRoot "uninstall.ps1") $stage
Copy-Item (Join-Path $PSScriptRoot "detect.ps1") $stage
& $IntuneWinAppUtil -c $stage -s "usbcontrol-agent.exe" -o $Output -q
if ($LASTEXITCODE -ne 0) { throw "IntuneWinAppUtil failed." }
Remove-Item $stage -Recurse -Force
Write-Output "Wrote the package under $Output. Add the enrollment token as an install argument in Intune, not inside this package."
