$ErrorActionPreference = "Stop"
Stop-Service usbcontrol-agent -ErrorAction SilentlyContinue
sc.exe delete usbcontrol-agent | Out-Null
$install = "$env:ProgramFiles\USB Control"
$data = "$env:ProgramData\USB Control"
if (Test-Path $install) { Remove-Item $install -Recurse -Force }
if (Test-Path $data) { Remove-Item $data -Recurse -Force }
exit 0
