# Package Library download hosts

The Patch Management Package Library downloads official vendor installers. When `PATCH_UPSTREAM_PROXY_URL` points at the single-URL OT Cloudflare Worker, add every hostname below to that proxy allowlist.

Catalog import follows HTTPS redirects after the same SSRF checks used for custom vendor caches. Allow both the catalog URL host and the known redirect hosts.

## Catalog URL hosts

- `the.earth.li` — PuTTY
- `winscp.net` — WinSCP download page
- `www.wireshark.org` — Wireshark
- `github.com` — PowerShell 7, OpenSSH, mRemoteNG, Notepad++, Greenshot, Git for Windows, 7-Zip GitHub assets
- `pkgs.tailscale.com` — Tailscale
- `dl.google.com` — Google Chrome Enterprise
- `download.mozilla.org` — Firefox ESR
- `go.microsoft.com` — Microsoft Edge Enterprise
- `ardownload3.adobe.com` — Adobe Acrobat Reader
- `download.documentfoundation.org` — LibreOffice
- `cdn01.foxitsoftware.com` — Foxit PDF Reader
- `www.7-zip.org` — 7-Zip
- `download.videolan.org` — VLC
- `www.voidtools.com` — Everything
- `update.code.visualstudio.com` — Visual Studio Code
- `zoom.us` — Zoom Workplace

## Known redirect and CDN hosts

- `cdn.winscp.net` — WinSCP signed CDN after the official download page
- `2.na.dl.wireshark.org` — Wireshark mirror sometimes used by wireshark.org
- `objects.githubusercontent.com` — legacy GitHub release asset host
- `release-assets.githubusercontent.com` — current GitHub release asset host
- `download-installer.cdn.mozilla.net` — Firefox ESR MSI
- `msedge.sf.dl.delivery.mp.microsoft.com` — Edge Enterprise MSI
- `ardownload2.adobe.com` — Adobe alternate download host
- `vscode.download.prss.microsoft.com` — VS Code installer CDN
- `cdn.zoom.us` — Zoom MSI CDN

LibreOffice starts at `download.documentfoundation.org` and may redirect to a Document Foundation MirrorBrain host. Foxit may redirect from `cdn01.foxitsoftware.com` to a signed object URL. Permit those redirect hosts on the OT proxy if catalog import follows them.

Adobe Acrobat Reader is larger than the default 512 MB package limit. Set `PATCH_MAX_PACKAGE_MB` to 1024 or higher before caching that installer.

Paint.NET is omitted because the vendor publishes a ZIP, and the package store accepts `.msi`, `.exe`, `.msix`, and `.msixbundle` only.
