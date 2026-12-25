export function safeGatewayUrl(raw: string): string {
  const value = (raw || "").trim().replace(/\/$/, "");
  if (!/^https?:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?$/.test(value)) {
    throw new Error("The server URL must be an http or https host with no extra characters.");
  }
  return value;
}

export function intuneDetectionScript(): string {
  return [
    "$path = Join-Path $env:ProgramFiles 'USB Control\\usbcontrol-agent.exe'",
    "if (Test-Path $path) { Write-Output 'PortCrest agent present'; exit 0 }",
    "exit 1",
  ].join("\r\n");
}

export function intuneInstallScript(input: { gateway: string; tokenHint: string }): string {
  return [
    "# PortCrest Win32 install helper. Keep USB enforcement in dry-run.",
    `$setup = Join-Path $PSScriptRoot 'PortCrest-Setup.exe'`,
    `if (-not (Test-Path $setup)) { throw 'PortCrest-Setup.exe is missing from the package.' }`,
    `Start-Process -FilePath $setup -ArgumentList '--server','${escapePs(input.gateway)}','--token','${escapePs(input.tokenHint)}' -Wait`,
  ].join("\r\n");
}

export function gpoStartupScript(input: { gateway: string; setupUrl: string }): string {
  return [
    "@echo off",
    "REM PortCrest GPO startup script. Enforcement stays in dry-run until an operator enables it.",
    `if exist \"%ProgramFiles%\\USB Control\\usbcontrol-agent.exe\" exit /b 0`,
    `powershell -NoProfile -ExecutionPolicy Bypass -Command \"Invoke-WebRequest -Uri '${escapePs(input.setupUrl)}' -OutFile $env:TEMP\\PortCrest-Setup.exe; Start-Process $env:TEMP\\PortCrest-Setup.exe -ArgumentList '--server','${escapePs(input.gateway)}' -Wait\"`,
  ].join("\r\n");
}

export function winrmPushScript(input: { hostnames: string[]; gateway: string; setupUrl: string }): string {
  const hosts = input.hostnames.map((name) => `'${escapePs(name)}'`).join(", ");
  return [
    "# PortCrest WinRM fleet push. Run as a domain admin. Does not enable USB enforcement.",
    `$hosts = @(${hosts})`,
    `$setupUrl = '${escapePs(input.setupUrl)}'`,
    `$gateway = '${escapePs(input.gateway)}'`,
    "foreach ($computer in $hosts) {",
    "  Invoke-Command -ComputerName $computer -ScriptBlock {",
    "    param($setupUrl, $gateway)",
    "    if (Test-Path (Join-Path $env:ProgramFiles 'USB Control\\usbcontrol-agent.exe')) { return }",
    "    $dest = Join-Path $env:TEMP 'PortCrest-Setup.exe'",
    "    Invoke-WebRequest -Uri $setupUrl -OutFile $dest",
    "    Start-Process -FilePath $dest -ArgumentList '--server', $gateway -Wait",
    "  } -ArgumentList $setupUrl, $gateway",
    "}",
  ].join("\r\n");
}

function escapePs(value: string): string {
  return (value || "").replace(/'/g, "''");
}
