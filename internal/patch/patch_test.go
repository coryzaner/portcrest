package patch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateWingetIDRejectsInjection(t *testing.T) {
	if _, err := ValidateWingetID("Mozilla.Firefox"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Mozilla.Firefox; calc", "../evil", "id with spaces", "$(reboot)", "a", "pkg|id"} {
		if _, err := ValidateWingetID(id); err == nil {
			t.Fatalf("expected rejection for %q", id)
		}
	}
	args, err := WingetUpgradeArgs("7zip.7zip")
	if err != nil {
		t.Fatal(err)
	}
	if args[0] != "upgrade" || args[2] != "7zip.7zip" || args[3] != "--exact" {
		t.Fatalf("args = %#v", args)
	}
}

func TestValidateInstallArgvRejectsShell(t *testing.T) {
	if _, err := ValidateInstallArgv([]string{"/qn", "/norestart"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateInstallArgv([]string{"cmd", "/c", "calc"}); err == nil {
		t.Fatal("shell wrapper must be rejected")
	}
	if _, err := ValidateInstallArgv([]string{"powershell", "-c", "Get-Process"}); err == nil {
		t.Fatal("powershell must be rejected")
	}
}

func TestVerifySHA256RejectsMismatchBeforeExecute(t *testing.T) {
	data := []byte("installer")
	if err := VerifySHA256(data, SHA256Hex(data)); err != nil {
		t.Fatal(err)
	}
	if err := VerifySHA256(data, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("mismatch must be rejected")
	}
	job := Job{Kind: "package", Package: &struct {
		ID               string   `json:"id"`
		StoredName       string   `json:"storedName"`
		SHA256           string   `json:"sha256"`
		Size             int64    `json:"size"`
		SilentArgs       []string `json:"silentArgs"`
		SuccessExitCodes []int    `json:"successExitCodes"`
		Extension        string   `json:"extension"`
		DownloadURL      string   `json:"downloadUrl"`
		DownloadVia      string   `json:"downloadVia"`
	}{StoredName: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi", SHA256: "0000000000000000000000000000000000000000000000000000000000000000", Extension: ".msi"}}
	result := RunJob(nil, job, func(Job) ([]byte, error) { return data, nil }, t.TempDir())
	if result.Status != "failed" || result.Detail == "" {
		t.Fatalf("result = %#v", result)
	}
}

func TestParseWingetUpgrade(t *testing.T) {
	out := []byte("Name Id Version Available Source\n---- -- ------- --------- ------\nMozilla Firefox Mozilla.Firefox 133.0 134.0 winget\n")
	rows := ParseWingetUpgrade(out)
	if len(rows) != 1 || rows[0].ID != "Mozilla.Firefox" || rows[0].Available != "134.0" {
		t.Fatalf("rows = %#v", rows)
	}
}

func TestFilterOSUpdatesHonorsKBSelection(t *testing.T) {
	updates := []OSUpdate{
		{KB: "KB5000001", Title: "Critical Update KB5000001"},
		{KB: "KB5000002", Title: "Important Update KB5000002"},
		{KB: "", Title: "Preview KB5000003"},
	}
	all := FilterOSUpdates(updates, nil)
	if len(all) != 3 {
		t.Fatalf("empty filter should keep all updates, got %#v", all)
	}
	selected := FilterOSUpdates(updates, []string{"kb5000002", "KB5000003"})
	if len(selected) != 2 || selected[0].KB != "KB5000002" || selected[1].Title != "Preview KB5000003" {
		t.Fatalf("selected = %#v", selected)
	}
	if len(FilterOSUpdates(updates, []string{"KB5999999"})) != 0 {
		t.Fatal("unmatched KBs must be excluded")
	}
}

func TestMsixInstallUsesAddAppxPackage(t *testing.T) {
	name, args, err := packageExec(`C:\ProgramData\PortCrest\staging\aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msix`, ".msix", nil)
	if err != nil {
		t.Fatal(err)
	}
	if name != "powershell.exe" {
		t.Fatalf("name = %s", name)
	}
	if len(args) != 4 || args[0] != "-NoProfile" || args[2] != "-EncodedCommand" {
		t.Fatalf("args = %#v", args)
	}
	script, err := DecodePowerShell(args[3])
	if err != nil || script != `Add-AppxPackage -LiteralPath 'C:\ProgramData\PortCrest\staging\aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msix'` {
		t.Fatalf("script = %q err=%v", script, err)
	}
	bundle, bundleArgs, err := packageExec(`C:\ProgramData\PortCrest\staging\aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msixbundle`, ".msixbundle", nil)
	if err != nil || bundle != "powershell.exe" || bundleArgs[2] != "-EncodedCommand" {
		t.Fatalf("bundle exec = %s %#v %v", bundle, bundleArgs, err)
	}
}

func TestMsixEncodedCommandKeepsSpacesInPath(t *testing.T) {
	path := `C:\ProgramData\USB Control\staging\app.msix`
	args, err := MsixArgs(path)
	if err != nil {
		t.Fatal(err)
	}
	if args[2] != "-EncodedCommand" {
		t.Fatalf("args = %#v", args)
	}
	script, err := DecodePowerShell(args[3])
	if err != nil {
		t.Fatal(err)
	}
	if script != `Add-AppxPackage -LiteralPath 'C:\ProgramData\USB Control\staging\app.msix'` {
		t.Fatalf("script = %q", script)
	}
	if _, err := MsixArgs("C:\\ProgramData\\USB Control\\staging\\app.msix\n"); err == nil {
		t.Fatal("newline in MSIX path must be rejected")
	}
}

func TestWuaResultOKAcceptsSuccessCodesOnly(t *testing.T) {
	if !WuaResultOK(2) || !WuaResultOK(3) {
		t.Fatal("Succeeded and SucceededWithErrors must pass")
	}
	for _, code := range []int{0, 1, 4, 5} {
		if WuaResultOK(code) {
			t.Fatalf("result code %d must fail the job", code)
		}
	}
}

func TestStageInstallerVerifiesHashInPrivateDir(t *testing.T) {
	dir := t.TempDir()
	data := []byte("installer-bytes")
	path, err := StageInstaller(dir, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi", data, SHA256Hex(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateInstallerPath(path, dir, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi"); err != nil {
		t.Fatal(err)
	}
	if _, err := StageInstaller(dir, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi", data, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("hash mismatch must be rejected")
	}
}

func TestStoredNameRejectsTraversal(t *testing.T) {
	if _, err := ValidateStoredName("../x.msi"); err == nil {
		t.Fatal("path traversal must be rejected")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}
