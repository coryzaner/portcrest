# Scanning

A block does not need a scan. A scan is the gate for storage the policy would otherwise allow, including an exception. Audit mode still mounts read-only and `noexec`. The scan is skipped only when an administrator marks a drive exception scan exempt. That choice is logged as `exception.scan_exempt`.

On Linux the agent scans every partition and block node on the interface. The volume stays `ro,noexec,nodev,nosuid` or unauthorized while that runs, and a new partition is scanned before the interface is authorized. On Windows the agent first writes a read-only, non-executable quarantine with no instance allow, scans every volume path that belongs to the drive, and only then adds an instance allow. The USB storage class deny stays. A missing engine, a stopped engine, a timeout, an incomplete result, or signatures older than 3 days leaves that deny in place.

The scanner is a separate process. It is not linked into the agent. Nothing from the drive is uploaded. Signature updates download definitions. They do not send customer files or hashes to VirusTotal or MAPS.

## Engines

Windows tries Microsoft Defender first (`Start-MpScan` / `MpCmdRun` style custom scan). A clean result needs exit 0 and a matching operational event. If Defender is off, passive, or a third-party product owns protection, the agent uses ClamAV (`clamdscan.exe`) when it is already installed. The expected path is `%ProgramFiles%\ClamAV\clamdscan.exe` or `clamdscan` on `PATH`.

Linux uses `clamdscan --fdpass`. `udisks` is ignored for USB block devices so the desktop does not mount the drive before the scan.

YARA is optional. An administrator pastes rules in the policy. The agent writes them to a private file and runs the `yara` command. A missing YARA binary fails closed when YARA is enabled.

## Fail closed

The result is not clean when the scanner is missing, the path is empty, the path is sysfs, the scan times out, signatures are older than the configured age, or the signature age is unknown. The default age is 72 hours (3 days), set in days on the policy page. Learning mode uses the same age limit.

Each scan event records the engine name, engine version, signature version and age, files scanned, detection names and SHA-256, duration, and result.

`USBC_OT_MODE=1`, `USBC_SIGNATURE_UPDATE=0`, or a server-hosted signature bundle stops the agent from starting `freshclam`. Endpoints then use the bundle the USB Control server distributes over the agent connection, or a bundle imported with `usbcontrol-agent import-signatures`. Otherwise a missing database may trigger one `freshclam` run when that binary is already installed. The installer does not download ClamAV or YARA.

## What this does not do

Encrypted-media checks on a lab VM: create one FAT image and one LUKS image, attach each as a removable disk, and confirm the FAT volume is blocked when `requireEncryption` is on while the LUKS volume follows the rest of the policy. Windows reports BitLocker status from `manage-bde -status` when that command succeeds. If it does not, the volume stays `encrypted: null` and the unknown-encryption rule applies. Do not treat a missing status as encrypted.

A Windows minifilter is not included. User mode can lose a race of a few hundred milliseconds before the volume is quarantined. Confirm one console keyboard with `usbcontrol-agent confirm-keyboard --instance <id>`. New keyboards follow policy and start in audit. A protocol-0 device with no keyboard usage page can still be missed when the report descriptor cannot be read.
