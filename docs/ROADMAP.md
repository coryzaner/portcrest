# Roadmap

This is the first working console, the Windows and Linux agents, and the controls that can be done without a kernel driver. The items below are the rest of the product. None of them require buying a certificate or an account from this repository; a person does those steps.

## Enforcement

- Windows kernel minifilter so a write to a blocked or read-only volume fails before the file is created. Needs an EV certificate from the Hardware Dev Center and a Microsoft-signed driver. Until then, device-installation restrictions and SetupAPI are the block.
- Linux: optional USBGuard-style default deny as an explicit admin mode. The flag exists (`--strict-usb-default-deny`) and stays off because it can disable the keyboard that is installing the agent.
- Per-volume encryption probes that do not assume the filesystem type (BitLocker To Go metadata, LUKS). Still no automatic format.
- Wi-Fi and Bluetooth block on Windows that names an interface and refuses to touch the NIC the agent uses to reach the console.

## Console and directory

- Customer self-hosted login with Entra ID (the OIDC flow is implemented; a tenant still has to create the app registration and grant admin consent).
- Group membership sync on a schedule, not only when an admin clicks Sync.
- Approver group checks against the signed-in user's object id. Platform sign-in does not include an Entra object id until someone uses Microsoft sign-in.
- Richer evidence PDF (the current file is a text PDF) and a signed export.

## Packaging

- Build the Intune `.intunewin` on Windows with `scripts/intune/build-intunewin.ps1`. The steps are in `docs/INTUNE.md`. An MSI wrapper is the same install, packaged with WiX.
- Authenticode for the Windows agent.
- A Linux package and a systemd unit. `deploy/usbcontrol-agent.service` is the unit. No paid certificate is required for Linux.

## Operations

- Backup of the agent CA key. Losing it means every computer must enroll again.
- Rate limits and retention for the audit log when it leaves the demo database.
- A hosted database if the console must keep data across restarts. The published app's disk is ephemeral, so the hosted console stays on sample data until that exists.

## Future

macOS is out of the product. These notes are here if that changes. They are not a supported agent and they are not built.

- Endpoint Security system extension: AUTH for mount and for execution, so the event is denied rather than unmounted after the fact. Apple grants `com.apple.developer.endpoint-security.client` to a specific team id. The extension needs a Developer ID certificate and notarization. Without the entitlement it will not start.
- A user-mode stand-in can read USB devices from IOKit or `ioreg` / `system_profiler` and external disks from DiskArbitration or `diskutil`. Unmount only external disks. Never unmount `disk0` or `/`. Read-only and noexec are a remount. Wi-Fi and Bluetooth stay off unless the policy says block.
- Intune could carry a signed PKG as a macOS line-of-business app. A configuration profile cannot grant the Endpoint Security entitlement.
