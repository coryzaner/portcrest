$ErrorActionPreference = "Stop"
$agent = Join-Path "$env:ProgramFiles\USB Control" "usbcontrol-agent.exe"
$data = "$env:ProgramData\USB Control"
$pin = $env:PORTCREST_UNINSTALL_PIN
if (-not $pin) { $pin = Read-Host "Uninstall PIN" }
if (Test-Path $agent) {
  & $agent authorize-stop --data $data --pin $pin
  if ($LASTEXITCODE -ne 0) { throw "The uninstall PIN was rejected." }
}
Stop-Service usbcontrol-agent -ErrorAction SilentlyContinue
sc.exe delete usbcontrol-agent | Out-Null
$install = "$env:ProgramFiles\USB Control"
$data = "$env:ProgramData\USB Control"
if (Test-Path $install) { Remove-Item $install -Recurse -Force }
if (Test-Path $data) { Remove-Item $data -Recurse -Force }
exit 0
