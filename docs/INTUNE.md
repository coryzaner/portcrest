# Deploying the Windows agent

Supported computers are Windows and Linux. Intune is one way to install the Windows agent. Computers that are not in Intune — unmanaged, domain-joined only, or enrolled in another product — install the same agent and enroll with a one-time token. The console shows the management source on each computer: Intune, or the agent.

A policy can target all computers, selected Entra or Active Directory groups, computers enrolled in Intune, computers Intune marks compliant, or computers that are not in Intune.

This repository does not contain an `.intunewin` or an MSI. Those are built on Windows. The scripts are `scripts/intune/` and `scripts/install-windows.ps1`.

The enrollment token is passed to `install.ps1`, which writes it to a file only SYSTEM and Administrators can read, enrolls with `--token-file`, and deletes the file. It is not stored in the package and not passed to `usbcontrol-agent` on the command line. Create the token in Setup. For a wide deployment, use one token per computer or a short-lived token from an admin workflow.

## Windows pilot setup wizard (x64)

For a lab, the Enrollment page offers a native Windows setup wizard when the build has generated the executable. Build it with `USBC_GATEWAY_HOST=<certificate-matching-host> PORTCREST_CA_FILE=<path-to-public-ca.crt> sh scripts/build-windows-download.sh` to preconfigure the gateway and public trust certificate (never a token) before running the Next.js build; the Docker image builds and copies these downloads automatically. The page links the binary and SHA-256 checksums.

Run the wizard as administrator, enter the actual HTTPS gateway URL (for a self-hosted gateway typically port 8444), paste a fresh one-time token and select the trusted public CA certificate from the gateway. The pilot uses the enrolled client certificate on port 8443, verifies the signed policy, uploads device inventory and sends a heartbeat. It does not write device restrictions, disable USB devices, or install a background service. The state is machine-protected under ProgramData\USB Control\Pilot. Existing pilot state is not overwritten; use a dedicated pilot computer. The pilot is not a production installer and the endpoint must not be represented as enforcing. Before enforcing, review the effective policy, secure cleanup/rollback, and code-sign the production package. Do not distribute the CA private key or rely on the interactive browser sign-in for the agent.

## Intune Win32 app

1. On Windows, build the agent:

   `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o usbcontrol-agent.exe ./cmd/usbcontrol-agent`

   Authenticode-sign it before a production assignment. A lab can use an unsigned binary.

2. Download [Microsoft Win32 Content Prep Tool](https://learn.microsoft.com/en-us/mem/intune/apps/apps-win32-prepare) (`IntuneWinAppUtil.exe`). From an elevated prompt:

   `powershell -File scripts/intune/build-intunewin.ps1 -AgentExe .\usbcontrol-agent.exe -IntuneWinAppUtil .\IntuneWinAppUtil.exe -Output .\out`

   The package contains `usbcontrol-agent.exe`, `install.ps1`, `uninstall.ps1`, and `detect.ps1`. It does not contain a token.

3. In Intune, add a Windows app of type Windows app (Win32) and upload the `.intunewin`.

   Install command:

   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Server https://console.example -Token PASTE_TOKEN_HERE`

   Uninstall command:

   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1`

   Detection: use a custom script and upload `scripts/intune/detect.ps1`. It exits 0 when `C:\Program Files\USB Control\usbcontrol-agent.exe` exists or the `usbcontrol-agent` service is installed. Run the script as system.

4. Put the token only in the install command Intune stores. Do not add it as a file in the package and do not log the install command.

5. Assign the app to an Entra device group. The same group can be selected on the policy page. For a self-hosted gateway, the install command uses `--ca` and the enroll port `8444` instead of `--system-roots`. `install.ps1` uses `--system-roots` because Intune talks to a public HTTPS console. Leave `USBC_LIVE_USB` unset to disable storage that is already plugged in. Set it to `0` for policy only, or `1` to also disable other blocked classes. That is not a BadUSB control. The installer does not download ClamAV. If `freshclam.exe` is already under Program Files, it registers an hourly update task.

6. Windows Home may ignore the policy registry keys. Target Pro, Enterprise, or Education.

The agent owns the numbered deny and allow lists under `Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions`. Do not also push a conflicting device-installation profile from Intune.

## Computers that are not in Intune

Use the same binary. Three ways:

### PowerShell

On the computer, as administrator, with `usbcontrol-agent.exe` next to the script:

`powershell -File scripts/install-windows.ps1 -Server https://console.example -Token PASTE_TOKEN_HERE`

The script copies the files to a temporary folder, runs `scripts/intune/install.ps1`, then deletes the temporary folder. The token is not written to disk.

### Group Policy

1. Put `usbcontrol-agent.exe` and `scripts/install-windows.ps1` (and `scripts/intune/install.ps1` beside it, which the script copies) on a share that computers can read, such as `\\files\software\usb-control\`.
2. Create a computer startup script that runs the command above. Store the token in a Group Policy preference that is not world-readable, or have the script read it from a locked-down file on the share. Do not put the token in a script that is committed or copied to every desktop.
3. The startup script runs as SYSTEM, which is the account the service uses after install.
4. Target the GPO at the Active Directory computer group. That same group can be the policy target in the console after Directory sync.

### MSI

An MSI is a wrapper around the same install. Build it with WiX or another packaging tool on Windows. The MSI should:

- install `usbcontrol-agent.exe` to `C:\Program Files\USB Control\`
- accept the server URL and the enrollment token as public properties (`SERVER`, `TOKEN`) and pass them to `install.ps1`
- not write `TOKEN` into a log or a property file that stays on disk
- use the same detection path and uninstall script

This repository does not ship an MSI.

## What the console shows

Each computer has a management source:

- **Intune · compliant** or **Intune · not compliant** when Directory sync matched the computer to an Intune device.
- **Agent · not in Intune** when the computer enrolled with the agent and Intune has no record of it.
- **Agent · Intune not checked yet** until a directory sync has run. A new enrollment starts as not in Intune.

A policy scoped to “Only computers enrolled in Intune” matches compliant and not-compliant Intune devices. “Only computers not in Intune” matches agent-managed computers. “All computers” matches every enrolled computer, including one whose Intune state is still unknown. Unknown does not count as enrolled.

Linux computers are always agent-managed. Install the Linux binary and the unit in `deploy/usbcontrol-agent.service`. They enroll with the same token flow.

