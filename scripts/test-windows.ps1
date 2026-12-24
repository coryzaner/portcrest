# Run on Windows. The HKCU round-trip does not edit HKLM.
# Immediate USB disable runs only when USBC_LIVE_USB=1, so a normal test will not disable devices.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
go test ./...
$env:CGO_ENABLED = "0"
go build -o "$env:TEMP\usbcontrol-agent.exe" ./cmd/usbcontrol-agent
Write-Host "windows agent built. Set USBC_LIVE_USB=1 only on a machine where disabling a USB device is intended."
