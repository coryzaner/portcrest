package platform

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/dlp"
	"usbcontrol.dev/agent/internal/policy"
)

func TestDLPFailsClosedWithoutAPath(t *testing.T) {
	doc := policy.Document{DLP: policy.DlpSettings{Enabled: true, Rules: []policy.DlpRule{{Kind: "credit-card", Enabled: true, Action: "block", Name: "Credit card"}}}}
	if dlpAllows(doc, Observed{}, nil) {
		t.Fatal("DLP allowed a drive with no inspectable path")
	}
	if dlpAllows(doc, Observed{Mount: "/etc", Mounts: []string{"/boot/efi", `C:\`}}, nil) {
		t.Fatal("DLP allowed a system path")
	}
	if storageReleased(doc, Observed{Class: "storage"}, nil, nil, "skip", time.Hour, nil, time.Now()) {
		t.Fatal("release succeeded when DLP had nothing to inspect")
	}
}

func TestWindowsRemovablePaths(t *testing.T) {
	guid := `\\?\Volume{12345678-1234-1234-1234-123456789abc}\`
	for _, path := range []string{`E:\`, `d:\`, guid} {
		if !safeMount(path) {
			t.Fatalf("rejected %s", path)
		}
	}
	for _, path := range []string{`C:\`, `c:\`, `\\server\share`, `\\server\share\file`, `E:\Windows`, `E:\..\Windows`, `..\..\etc`, `\\?\C:\`, `\\?\Volume{not-a-guid}\`, `/etc`, ""} {
		if safeMount(path) {
			t.Fatalf("accepted %s", path)
		}
	}
}

func TestWindowsPathFindingBlocksRelease(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cards.txt"), []byte("card 4111-1111-1111-1111"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevStat, prevInspect := statContent, inspectContent
	t.Cleanup(func() {
		statContent = prevStat
		inspectContent = prevInspect
	})
	statContent = func(path string) (os.FileInfo, error) {
		if path == `E:\` {
			return os.Stat(dir)
		}
		return os.Stat(path)
	}
	inspectContent = func(path string, rules []dlp.Rule, magicBytes, authenticode string, maxBytes int) ([]dlp.Finding, error) {
		if path == `E:\` {
			return dlp.InspectConfiguredLimit(dir, rules, magicBytes, authenticode, maxBytes)
		}
		return dlp.InspectConfiguredLimit(path, rules, magicBytes, authenticode, maxBytes)
	}
	doc := policy.Document{DLP: policy.DlpSettings{Enabled: true, Rules: []policy.DlpRule{{Kind: "credit-card", Enabled: true, Action: "block", Name: "Credit card"}}}}
	device := Observed{Class: "storage", VendorID: "0b0d", ProductID: "5501", Serial: "WIN-1", Mount: `E:\`}
	if paths := contentPaths(device); len(paths) != 1 || paths[0] != `E:\` {
		t.Fatalf("paths %#v", paths)
	}
	if dlpAllows(doc, device, nil) {
		t.Fatal("a credit-card finding on E:\\ did not block release")
	}
}
