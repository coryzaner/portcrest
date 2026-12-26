import { parseInstallArgv } from "./patches.js";
import { validateUpstreamUrl } from "./patch-proxy.js";

export const PACKAGE_LIBRARY_CATEGORIES = ["Browsers", "PDF & Docs", "Admin & Transfer", "Utilities", "Dev & Comms"] as const;
export type PackageLibraryCategory = (typeof PACKAGE_LIBRARY_CATEGORIES)[number];
export type PackageInstallerType = "msi" | "exe";
export type PackageRebootBehavior = "none" | "if-required";

export type PackageLibraryEntry = {
  id: string;
  name: string;
  vendor: string;
  category: PackageLibraryCategory;
  arch: "x64";
  installerType: PackageInstallerType;
  description: string;
  downloadUrl: string;
  filename: string;
  silentInstallArgs: string[];
  silentUninstallArgs: string[];
  detectName: string;
  rebootBehavior: PackageRebootBehavior;
  htmlInterstitial?: boolean;
};

export const PACKAGE_LIBRARY: PackageLibraryEntry[] = [
  {
    id: "putty",
    name: "PuTTY",
    vendor: "Simon Tatham",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "SSH, Telnet, and serial console client. Official 64-bit MSI from the PuTTY project.",
    downloadUrl: "https://the.earth.li/~sgtatham/putty/latest/w64/putty-64bit-installer.msi",
    filename: "putty-64bit-installer.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "PuTTY",
    rebootBehavior: "none",
  },
  {
    id: "winscp",
    name: "WinSCP",
    vendor: "WinSCP",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "SFTP, SCP, S3, and WebDAV file transfer client. Official WinSCP MSI for automated installs.",
    downloadUrl: "https://winscp.net/download/WinSCP-6.7.2.msi/download",
    filename: "WinSCP-6.7.2.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "WinSCP",
    rebootBehavior: "none",
    htmlInterstitial: true,
  },
  {
    id: "wireshark",
    name: "Wireshark",
    vendor: "Wireshark Foundation",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "Network protocol analyzer. Official 64-bit MSI from wireshark.org.",
    downloadUrl: "https://www.wireshark.org/download/win64/Wireshark-latest-x64.msi",
    filename: "Wireshark-latest-x64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Wireshark",
    rebootBehavior: "if-required",
  },
  {
    id: "powershell-7",
    name: "PowerShell 7",
    vendor: "Microsoft",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "PowerShell 7 LTS/stable x64 MSI from the official PowerShell GitHub releases.",
    downloadUrl: "https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/PowerShell-7.6.11-win-x64.msi",
    filename: "PowerShell-7.6.11-win-x64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "PowerShell 7",
    rebootBehavior: "if-required",
  },
  {
    id: "tailscale",
    name: "Tailscale",
    vendor: "Tailscale",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "Mesh VPN client. Official latest amd64 MSI from pkgs.tailscale.com.",
    downloadUrl: "https://pkgs.tailscale.com/stable/tailscale-setup-latest-amd64.msi",
    filename: "tailscale-setup-amd64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Tailscale",
    rebootBehavior: "none",
  },
  {
    id: "openssh",
    name: "OpenSSH for Windows",
    vendor: "Microsoft",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "Win32-OpenSSH 64-bit MSI from the official PowerShell GitHub releases.",
    downloadUrl: "https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64-v10.4.0.0.msi",
    filename: "OpenSSH-Win64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "OpenSSH",
    rebootBehavior: "none",
  },
  {
    id: "mremoteng",
    name: "mRemoteNG",
    vendor: "mRemoteNG",
    category: "Admin & Transfer",
    arch: "x64",
    installerType: "msi",
    description: "Multi-protocol remote connections manager. Official mRemoteNG MSI from GitHub releases.",
    downloadUrl: "https://github.com/mRemoteNG/mRemoteNG/releases/download/v1.76.20/mRemoteNG-Installer-1.76.20.24615.msi",
    filename: "mRemoteNG-Installer.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "mRemoteNG",
    rebootBehavior: "none",
  },
  {
    id: "chrome-enterprise",
    name: "Google Chrome Enterprise",
    vendor: "Google",
    category: "Browsers",
    arch: "x64",
    installerType: "msi",
    description: "Chrome Enterprise 64-bit standalone MSI from Google.",
    downloadUrl: "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi",
    filename: "googlechromestandaloneenterprise64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Google Chrome",
    rebootBehavior: "if-required",
  },
  {
    id: "firefox-esr",
    name: "Mozilla Firefox ESR",
    vendor: "Mozilla",
    category: "Browsers",
    arch: "x64",
    installerType: "msi",
    description: "Firefox Extended Support Release 64-bit MSI from Mozilla.",
    downloadUrl: "https://download.mozilla.org/?product=firefox-esr-msi-latest-ssl&os=win64&lang=en-US",
    filename: "Firefox-ESR-win64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Mozilla Firefox",
    rebootBehavior: "if-required",
  },
  {
    id: "edge-enterprise",
    name: "Microsoft Edge Enterprise",
    vendor: "Microsoft",
    category: "Browsers",
    arch: "x64",
    installerType: "msi",
    description: "Microsoft Edge Stable Enterprise 64-bit MSI from Microsoft.",
    downloadUrl: "https://go.microsoft.com/fwlink/?LinkID=2093437",
    filename: "MicrosoftEdgeEnterpriseX64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Microsoft Edge",
    rebootBehavior: "if-required",
  },
  {
    id: "adobe-reader",
    name: "Adobe Acrobat Reader",
    vendor: "Adobe",
    category: "PDF & Docs",
    arch: "x64",
    installerType: "exe",
    description: "Acrobat Reader DC 64-bit MUI enterprise installer from Adobe. Needs PATCH_MAX_PACKAGE_MB of 1024 or higher.",
    downloadUrl: "https://ardownload3.adobe.com/pub/adobe/acrobat/win/AcrobatDC/2600322210/AcroRdrDCx642600322210_MUI.exe",
    filename: "AcroRdrDCx64_MUI.exe",
    silentInstallArgs: ["-sfx_nu", "/sAll", "/rs", "/msi"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Adobe Acrobat",
    rebootBehavior: "if-required",
  },
  {
    id: "libreoffice",
    name: "LibreOffice",
    vendor: "The Document Foundation",
    category: "PDF & Docs",
    arch: "x64",
    installerType: "msi",
    description: "LibreOffice 64-bit MSI from the Document Foundation download service.",
    downloadUrl: "https://download.documentfoundation.org/libreoffice/stable/26.8.4/win/x86_64/LibreOffice_26.8.4_Win_x86-64.msi",
    filename: "LibreOffice_Win_x86-64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "LibreOffice",
    rebootBehavior: "if-required",
  },
  {
    id: "foxit-reader",
    name: "Foxit PDF Reader",
    vendor: "Foxit",
    category: "PDF & Docs",
    arch: "x64",
    installerType: "msi",
    description: "Foxit PDF Reader enterprise MSI from Foxit's official CDN.",
    downloadUrl: "https://cdn01.foxitsoftware.com/product/reader/desktop/win/2025.2.0/FoxitPDFReader20252_L10N_Setup.msi",
    filename: "FoxitPDFReader_L10N_Setup.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Foxit PDF Reader",
    rebootBehavior: "if-required",
  },
  {
    id: "7zip",
    name: "7-Zip",
    vendor: "Igor Pavlov",
    category: "Utilities",
    arch: "x64",
    installerType: "msi",
    description: "7-Zip 64-bit MSI from the official 7-Zip download site.",
    downloadUrl: "https://www.7-zip.org/a/7z2606-x64.msi",
    filename: "7z-x64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "7-Zip",
    rebootBehavior: "none",
  },
  {
    id: "notepadpp",
    name: "Notepad++",
    vendor: "Notepad++",
    category: "Utilities",
    arch: "x64",
    installerType: "exe",
    description: "Notepad++ 64-bit installer from the official GitHub releases.",
    downloadUrl: "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.x64.exe",
    filename: "npp-Installer-x64.exe",
    silentInstallArgs: ["/S"],
    silentUninstallArgs: ["/S"],
    detectName: "Notepad++",
    rebootBehavior: "none",
  },
  {
    id: "vlc",
    name: "VLC media player",
    vendor: "VideoLAN",
    category: "Utilities",
    arch: "x64",
    installerType: "msi",
    description: "VLC 64-bit MSI from the official VideoLAN download server.",
    downloadUrl: "https://download.videolan.org/pub/videolan/vlc/last/win64/vlc-3.0.24-win64.msi",
    filename: "vlc-win64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "VLC media player",
    rebootBehavior: "none",
  },
  {
    id: "greenshot",
    name: "Greenshot",
    vendor: "Greenshot",
    category: "Utilities",
    arch: "x64",
    installerType: "exe",
    description: "Screenshot tool. Official Greenshot installer from GitHub releases.",
    downloadUrl: "https://github.com/greenshot/greenshot/releases/download/v1.3.328/Greenshot-INSTALLER-1.3.328-RELEASE.exe",
    filename: "Greenshot-INSTALLER.exe",
    silentInstallArgs: ["/VERYSILENT", "/NORESTART"],
    silentUninstallArgs: ["/VERYSILENT", "/NORESTART"],
    detectName: "Greenshot",
    rebootBehavior: "none",
  },
  {
    id: "everything",
    name: "Everything Search",
    vendor: "voidtools",
    category: "Utilities",
    arch: "x64",
    installerType: "msi",
    description: "Everything file search. Official 64-bit MSI from voidtools.",
    downloadUrl: "https://www.voidtools.com/Everything-1.4.1.1032.x64.msi",
    filename: "Everything-x64.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Everything",
    rebootBehavior: "none",
  },
  {
    id: "git",
    name: "Git for Windows",
    vendor: "Git for Windows",
    category: "Dev & Comms",
    arch: "x64",
    installerType: "exe",
    description: "Git for Windows 64-bit installer from the official GitHub releases.",
    downloadUrl: "https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/Git-2.56.1.2-64-bit.exe",
    filename: "Git-64-bit.exe",
    silentInstallArgs: ["/VERYSILENT", "/NORESTART"],
    silentUninstallArgs: ["/VERYSILENT", "/NORESTART"],
    detectName: "Git",
    rebootBehavior: "none",
  },
  {
    id: "vscode",
    name: "Visual Studio Code",
    vendor: "Microsoft",
    category: "Dev & Comms",
    arch: "x64",
    installerType: "exe",
    description: "VS Code system installer for 64-bit Windows from Microsoft.",
    downloadUrl: "https://update.code.visualstudio.com/latest/win32-x64/stable",
    filename: "VSCodeSetup-x64.exe",
    silentInstallArgs: ["/VERYSILENT", "/NORESTART"],
    silentUninstallArgs: ["/VERYSILENT", "/NORESTART"],
    detectName: "Microsoft Visual Studio Code",
    rebootBehavior: "if-required",
  },
  {
    id: "zoom",
    name: "Zoom Workplace",
    vendor: "Zoom",
    category: "Dev & Comms",
    arch: "x64",
    installerType: "msi",
    description: "Zoom Workplace 64-bit MSI from Zoom.",
    downloadUrl: "https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64",
    filename: "ZoomInstallerFull.msi",
    silentInstallArgs: ["/qn", "/norestart"],
    silentUninstallArgs: ["/qn", "/norestart"],
    detectName: "Zoom",
    rebootBehavior: "if-required",
  },
];

/** Unique vendor and known redirect hosts the OT proxy allowlist must permit. */
export const PACKAGE_LIBRARY_DOWNLOAD_HOSTS = [
  "the.earth.li",
  "winscp.net",
  "cdn.winscp.net",
  "www.wireshark.org",
  "2.na.dl.wireshark.org",
  "github.com",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "pkgs.tailscale.com",
  "dl.google.com",
  "download.mozilla.org",
  "download-installer.cdn.mozilla.net",
  "go.microsoft.com",
  "msedge.sf.dl.delivery.mp.microsoft.com",
  "ardownload2.adobe.com",
  "ardownload3.adobe.com",
  "download.documentfoundation.org",
  "cdn01.foxitsoftware.com",
  "www.7-zip.org",
  "download.videolan.org",
  "www.voidtools.com",
  "update.code.visualstudio.com",
  "vscode.download.prss.microsoft.com",
  "zoom.us",
  "cdn.zoom.us",
] as const;

const CATALOG_ID = /^[a-z0-9][a-z0-9-]{1,62}$/;

export function catalogEntry(id: string): PackageLibraryEntry | undefined {
  const key = String(id || "").trim().toLowerCase();
  return PACKAGE_LIBRARY.find((entry) => entry.id === key);
}

export function assertCatalogId(id: string): string {
  const key = String(id || "").trim().toLowerCase();
  if (!CATALOG_ID.test(key) || !catalogEntry(key)) throw new Error("That catalog package was not found.");
  return key;
}

export function validateCatalogEntry(entry: PackageLibraryEntry): PackageLibraryEntry {
  if (!CATALOG_ID.test(entry.id)) throw new Error(`Catalog id ${entry.id} was rejected.`);
  if (!entry.name.trim() || !entry.vendor.trim() || !entry.description.trim() || !entry.detectName.trim()) {
    throw new Error(`Catalog entry ${entry.id} is missing required text.`);
  }
  if (!PACKAGE_LIBRARY_CATEGORIES.includes(entry.category)) throw new Error(`Catalog entry ${entry.id} has an unknown category.`);
  if (entry.arch !== "x64") throw new Error(`Catalog entry ${entry.id} must be x64.`);
  if (entry.installerType !== "msi" && entry.installerType !== "exe") throw new Error(`Catalog entry ${entry.id} has an invalid installer type.`);
  if (entry.rebootBehavior !== "none" && entry.rebootBehavior !== "if-required") throw new Error(`Catalog entry ${entry.id} has an invalid reboot behavior.`);
  const url = validateUpstreamUrl(entry.downloadUrl);
  if (url.protocol !== "https:") throw new Error(`Catalog entry ${entry.id} must use HTTPS.`);
  if (!entry.filename.toLowerCase().endsWith(`.${entry.installerType}`)) throw new Error(`Catalog entry ${entry.id} filename does not match the installer type.`);
  if (!entry.silentInstallArgs.length) throw new Error(`Catalog entry ${entry.id} is missing silent install arguments.`);
  parseInstallArgv(entry.silentInstallArgs);
  if (entry.silentUninstallArgs.length) parseInstallArgv(entry.silentUninstallArgs);
  return entry;
}

export function validatePackageLibrary(entries: PackageLibraryEntry[] = PACKAGE_LIBRARY): PackageLibraryEntry[] {
  const ids = new Set<string>();
  for (const entry of entries) {
    validateCatalogEntry(entry);
    if (ids.has(entry.id)) throw new Error(`Duplicate catalog id ${entry.id}.`);
    ids.add(entry.id);
  }
  if (entries.length < 20 || entries.length > 24) throw new Error("The package library must contain 20 to 24 entries.");
  return entries;
}

export function catalogHostnames(entries: PackageLibraryEntry[] = PACKAGE_LIBRARY): string[] {
  const hosts = new Set<string>(PACKAGE_LIBRARY_DOWNLOAD_HOSTS);
  for (const entry of entries) hosts.add(new URL(entry.downloadUrl).hostname.toLowerCase());
  return [...hosts].sort();
}

export function inventoryMatchesDetectName(appName: string, detectName: string): boolean {
  const haystack = String(appName || "").trim().toLowerCase();
  const needle = String(detectName || "").trim().toLowerCase();
  return Boolean(haystack && needle && haystack.includes(needle));
}

export function catalogInstallCounts(
  inventories: { endpointId: string; apps: { name: string }[] }[],
  detectName: string,
): { installed: number; missing: number } {
  let installed = 0;
  for (const inventory of inventories) {
    if (inventory.apps.some((app) => inventoryMatchesDetectName(app.name, detectName))) installed += 1;
  }
  return { installed, missing: Math.max(0, inventories.length - installed) };
}

export function extractOfficialInstallerUrl(html: string, allowedHosts: string[]): string {
  const hosts = new Set(allowedHosts.map((host) => host.toLowerCase()));
  const matches = String(html || "").match(/https:\/\/[^\s"'<>]+/gi) || [];
  for (const raw of matches) {
    try {
      const url = validateUpstreamUrl(raw.replace(/&amp;/g, "&"));
      const path = url.pathname.toLowerCase();
      if (!hosts.has(url.hostname.toLowerCase())) continue;
      if (path.endsWith(".msi") || path.endsWith(".exe") || path.includes(".msi") || path.includes(".exe")) return url.href;
    } catch {
      // Skip interstitial links that fail the HTTPS/SSRF checks.
    }
  }
  throw new Error("The vendor download page did not include an official installer URL.");
}

validatePackageLibrary();
