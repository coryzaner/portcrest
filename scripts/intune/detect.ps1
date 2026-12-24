$exe = "$env:ProgramFiles\USB Control\usbcontrol-agent.exe"
$service = Get-Service -Name usbcontrol-agent -ErrorAction SilentlyContinue
if ((Test-Path $exe) -or $service) {
  Write-Output "Installed"
  exit 0
}
exit 1
