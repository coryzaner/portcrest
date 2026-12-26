package support

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactJSONOmitsSecretsTokensAndUnlockMaterial(t *testing.T) {
	raw := []byte(`{
		"endpointId":"ep_lab",
		"token":"super-secret-bearer",
		"keyPem":"-----BEGIN KEY-----",
		"certPem":"-----BEGIN CERT-----",
		"unlockKey":"unlock-secret",
		"uninstallPinHash":"pin-hash",
		"password":"hunter2",
		"localGrants":[{"id":"gr1","token":"grant-jwt","serial":"S1"}],
		"nested":{"authorization":"Bearer abc","safe":"ok"}
	}`)
	clean := RedactJSON(raw)
	text := string(clean)
	for _, secret := range []string{"super-secret-bearer", "BEGIN KEY", "BEGIN CERT", "unlock-secret", "pin-hash", "hunter2", "grant-jwt", "Bearer abc"} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret %q survived redaction: %s", secret, text)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(clean, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["endpointId"] != "ep_lab" {
		t.Fatalf("safe field dropped: %#v", parsed)
	}
}

func TestWriteBundleNeverIncludesSecretsOrEscapesDestination(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	state := []byte(`{"endpointId":"ep_lab","token":"tok-live","keyPem":"PRIVATE","unlockKey":"unlock-me"}`)
	if err := os.WriteFile(filepath.Join(dataDir, "state.json"), state, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "logs", "agent.log"), []byte("token=tok-live sync ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "Downloads")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, err := WriteBundle(BundleInput{
		DataDir:     dataDir,
		Destination: outDir,
		TrayLog:     "tray started\npassword=hunter2\n{\"token\":\"tok-live\",\"unlockKey\":\"unlock-me\"}\n-----BEGIN RSA PRIVATE KEY-----\nABC123\n-----END RSA PRIVATE KEY-----\n",
		Snapshot:    []byte(`{"endpointId":"ep_lab","token":"tok-live"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(path, outDir) {
		t.Fatalf("bundle wrote outside destination: %s", path)
	}
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var combined strings.Builder
	for _, file := range reader.File {
		if strings.Contains(file.Name, "..") || strings.HasPrefix(file.Name, "/") || strings.Contains(file.Name, `\`) {
			t.Fatalf("unsafe zip entry %q", file.Name)
		}
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64*1024)
		n, _ := rc.Read(buf)
		_ = rc.Close()
		combined.Write(buf[:n])
	}
	text := combined.String()
	for _, secret := range []string{"tok-live", "PRIVATE", "unlock-me", "hunter2", "ABC123", "BEGIN RSA PRIVATE KEY"} {
		if strings.Contains(text, secret) {
			t.Fatalf("bundle leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "ep_lab") {
		t.Fatal("bundle omitted safe endpoint id")
	}
}

func TestRedactLogTextRemovesJSONSecretsAndPEMBlocks(t *testing.T) {
	raw := "sync {\"token\":\"live-bearer\",\"unlockKey\":\"unlock-me\",\"password\":\"hunter2\",\"authorization\":\"Bearer abc\"}\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\nendpoint ep_lab\n"
	clean := RedactText(raw)
	for _, secret := range []string{"live-bearer", "unlock-me", "hunter2", "Bearer abc", "MIIEvQIBADANBg", "BEGIN PRIVATE KEY"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("secret %q survived: %s", secret, clean)
		}
	}
	if !strings.Contains(clean, "ep_lab") {
		t.Fatal("safe log text was removed")
	}
}

func TestSafeJoinRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	if _, err := SafeJoin(root, "../etc/passwd"); err == nil {
		t.Fatal("path traversal was allowed")
	}
	if _, err := SafeJoin(root, "/etc/passwd"); err == nil {
		t.Fatal("absolute path was allowed")
	}
	got, err := SafeJoin(root, "diagnostics.json")
	if err != nil || !strings.HasPrefix(got, root) {
		t.Fatalf("safe join failed: %s %v", got, err)
	}
}
