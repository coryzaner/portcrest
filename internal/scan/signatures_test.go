package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncVerifiesAndRejectsABadChecksum(t *testing.T) {
	dir := t.TempDir()
	body := []byte("ClamAV-VDB:daily-1\n")
	sum := digest(body)
	var gotPath string
	local, err := SyncAdvertised(dir, Advertised{
		ID: "sig_test", Engine: "clamav", Version: "daily-1", SHA256: sum,
		PublishedAt: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
		SizeBytes:   int64(len(body)), Path: "/api/v1/agent/signatures/sig_test",
	}, func(path string) ([]byte, error) {
		gotPath = path
		return body, nil
	})
	if err != nil || gotPath != "/api/v1/agent/signatures/sig_test" || local.SHA256 != sum {
		t.Fatalf("sync path %s err %v local %#v", gotPath, err, local)
	}
	verified, ok := VerifiedLocal(dir)
	if !ok || verified.Version != "daily-1" {
		t.Fatalf("verified %#v %v", verified, ok)
	}
	fresh := ApplyLocalFreshness(Probe{Name: "clamav"}, dir, time.Now())
	if got := Decide(fresh, nil, nil, 72*time.Hour); got.Result != "clean" {
		t.Fatalf("fresh verified bundle should scan clean, got %s", got.Result)
	}

	_, err = SyncAdvertised(dir, Advertised{
		ID: "sig_bad", Engine: "clamav", Version: "daily-2", SHA256: hex.EncodeToString(bytes32(9)),
		PublishedAt: time.Now().UTC().Format(time.RFC3339), SizeBytes: int64(len(body)),
		Path: "/api/v1/agent/signatures/sig_bad",
	}, func(string) ([]byte, error) { return body, nil })
	if err == nil || err.Error() != "signature checksum does not match" {
		t.Fatalf("mismatch err %v", err)
	}
	kept, ok := VerifiedLocal(dir)
	if !ok || kept.SHA256 != sum || kept.Version != "daily-1" {
		t.Fatalf("mismatch replaced the bundle: %#v", kept)
	}
}

func TestImportAndStaleBundleFailClosed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(t.TempDir(), "daily.cvd")
	body := []byte("offline-bundle")
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := digest(body)
	imported, err := ImportBundle(dir, file, sum)
	if err != nil || imported.Source != "cli" || imported.SHA256 != sum {
		t.Fatalf("import %#v %v", imported, err)
	}
	if _, err := ImportBundle(dir, file, hex.EncodeToString(bytes32(1))); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
	kept, ok := VerifiedLocal(dir)
	if !ok || kept.SHA256 != sum {
		t.Fatal("failed import replaced the bundle")
	}

	stale := kept
	stale.PublishedAt = time.Now().Add(-96 * time.Hour).UTC().Format(time.RFC3339)
	if err := installBundle(engineHome(dir, "clamav"), stale, body); err != nil {
		t.Fatal(err)
	}
	probe := ApplyLocalFreshness(Probe{Name: "clamav"}, dir, time.Now())
	if got := Decide(probe, nil, nil, 72*time.Hour); got.Result != "failed" {
		t.Fatalf("stale bundle should keep the drive blocked, got %s", got.Result)
	}

	if err := os.WriteFile(filepath.Join(engineHome(dir, "clamav"), kept.Filename), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := ApplyLocalFreshness(Probe{Name: "clamav"}, dir, time.Now())
	if broken.SignatureKnown {
		t.Fatal("checksum mismatch was treated as fresh")
	}
	if got := Decide(broken, nil, nil, 72*time.Hour); got.Result != "failed" {
		t.Fatalf("corrupt bundle got %s", got.Result)
	}
}

func TestOTModeNeverRunsFreshclam(t *testing.T) {
	dir := t.TempDir()
	withoutSystemDB(t)
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	t.Setenv("USBC_OT_MODE", "1")
	t.Setenv("USBC_SIGNATURE_UPDATE", "")
	t.Setenv("USBC_SIGNATURE_SOURCE", "")
	if MayUpdateFromInternet() {
		t.Fatal("OT mode still allows internet signature updates")
	}
	called := watchFreshclam(t)
	if _, _ = refreshSignatures(time.Now()); called() {
		t.Fatal("freshclam ran while OT mode is on")
	}

	t.Setenv("USBC_OT_MODE", "")
	t.Setenv("USBC_SIGNATURE_UPDATE", "0")
	if _, _ = refreshSignatures(time.Now()); called() {
		t.Fatal("freshclam ran while signature updates are disabled")
	}
	for _, value := range []string{"true", "YES", "Yes"} {
		t.Setenv("USBC_OT_MODE", value)
		t.Setenv("USBC_SIGNATURE_UPDATE", "")
		if MayUpdateFromInternet() {
			t.Fatalf("OT mode %q still allows internet signature updates", value)
		}
	}
}

func TestServerHostedBundleSkipsFreshclam(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	t.Setenv("USBC_OT_MODE", "")
	t.Setenv("USBC_SIGNATURE_UPDATE", "")
	t.Setenv("USBC_SIGNATURE_SOURCE", "")
	file := filepath.Join(t.TempDir(), "daily.cvd")
	if err := os.WriteFile(file, []byte("server-bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportBundle(dir, file, ""); err != nil {
		t.Fatal(err)
	}
	if MayUpdateFromInternet() {
		t.Fatal("a configured signature bundle still allows freshclam")
	}
	called := watchFreshclam(t)
	if _, known := refreshSignatures(time.Now()); !known || called() {
		t.Fatalf("known %v freshclam %v", known, called())
	}
}

func TestFreshclamOnlyWhenNoManagedBundle(t *testing.T) {
	dir := t.TempDir()
	withoutSystemDB(t)
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	t.Setenv("USBC_OT_MODE", "")
	t.Setenv("USBC_SIGNATURE_UPDATE", "")
	t.Setenv("USBC_SIGNATURE_SOURCE", "")
	if !MayUpdateFromInternet() {
		t.Fatal("updates should be allowed when no bundle is configured")
	}
	called := watchFreshclam(t)
	_, _ = refreshSignatures(time.Now())
	if !called() {
		t.Fatal("freshclam did not run for a missing database outside OT mode")
	}
}

func TestBothEnginesStaySeparateAndTamperingRedownloads(t *testing.T) {
	dir := t.TempDir()
	clamFile := filepath.Join(t.TempDir(), "daily.cvd")
	yaraFile := filepath.Join(t.TempDir(), "rules.yar")
	clamBody := []byte("clam-bytes")
	yaraBody := []byte("yara-bytes")
	if err := os.WriteFile(clamFile, clamBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(yaraFile, yaraBody, 0o600); err != nil {
		t.Fatal(err)
	}
	clam, err := ImportBundle(dir, clamFile, "")
	if err != nil {
		t.Fatal(err)
	}
	yara, err := ImportBundle(dir, yaraFile, "")
	if err != nil {
		t.Fatal(err)
	}
	keptClam, ok := VerifiedEngine(dir, "clamav")
	keptYara, yaraOK := VerifiedEngine(dir, "yara")
	if !ok || !yaraOK || keptClam.SHA256 != clam.SHA256 || keptYara.SHA256 != yara.SHA256 || keptClam.SHA256 == keptYara.SHA256 {
		t.Fatalf("engines clobbered clam %#v yara %#v", keptClam, keptYara)
	}
	if strings.Contains(keptClam.Filename, "yar") || strings.Contains(keptYara.Filename, "cvd") {
		t.Fatalf("filenames crossed %#v %#v", keptClam.Filename, keptYara.Filename)
	}
	if err := os.WriteFile(filepath.Join(engineHome(dir, "clamav"), keptClam.Filename), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	when := keptClam.PublishedAt
	restored, err := SyncAdvertised(dir, Advertised{
		ID: "sig_clam", Engine: "clamav", Version: keptClam.Version, SHA256: clam.SHA256, PublishedAt: when,
		SizeBytes: int64(len(clamBody)), Path: "/api/v1/agent/signatures/sig_clam",
	}, func(string) ([]byte, error) {
		calls++
		return clamBody, nil
	})
	if err != nil || calls != 1 || restored.SHA256 != clam.SHA256 {
		t.Fatalf("tampered bundle was not repaired calls %d err %v %#v", calls, err, restored)
	}
	again, ok := VerifiedEngine(dir, "clamav")
	if !ok || again.SHA256 != clam.SHA256 {
		t.Fatal("repair did not restore the checksum")
	}
	if still, ok := VerifiedEngine(dir, "yara"); !ok || still.SHA256 != yara.SHA256 {
		t.Fatal("repair changed the yara bundle")
	}
}

func TestRenameFailureKeepsThePreviousBundle(t *testing.T) {
	dir := t.TempDir()
	home := engineHome(dir, "clamav")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "daily.cvd")
	if err := os.WriteFile(target, []byte("good"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := renamePath
	renamePath = func(string, string) error { return errors.New("busy") }
	t.Cleanup(func() { renamePath = previous })
	if err := writeAtomic(home, "daily.cvd", []byte("replacement")); err == nil {
		t.Fatal("rename failure was ignored")
	}
	raw, err := os.ReadFile(target)
	if err != nil || string(raw) != "good" {
		t.Fatalf("previous bundle was removed: %q %v", raw, err)
	}
}

func TestManagedBundleUsesClamscanFileAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	file := filepath.Join(t.TempDir(), "daily.cvd")
	body := []byte("managed-db")
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err := ImportBundle(dir, file, "")
	if err != nil {
		t.Fatal(err)
	}
	previous := lookPath
	t.Cleanup(func() { lookPath = previous })
	var seen []string
	lookPath = func(name string) (string, error) {
		seen = append(seen, name)
		if name == "clamdscan" {
			return "/usr/bin/clamdscan", nil
		}
		return "", exec.ErrNotFound
	}
	probe := clamProbe(filepath.Join(t.TempDir(), "drive"), 72*time.Hour)
	if got := Decide(probe, nil, nil, 72*time.Hour); got.Result != "failed" {
		t.Fatalf("missing clamscan got %s", got.Result)
	}
	for _, name := range seen {
		if name == "clamdscan" {
			t.Fatal("managed bundle fell back to clamdscan")
		}
	}
	lookPath = func(name string) (string, error) {
		if name == "clamscan" {
			return "/usr/bin/clamscan", nil
		}
		return "", exec.ErrNotFound
	}
	binary, args, err := clamCommand()
	if err != nil || binary != "/usr/bin/clamscan" {
		t.Fatalf("command %s %v", binary, err)
	}
	want := "--database=" + filepath.Join(engineHome(dir, "clamav"), imported.Filename)
	if len(args) == 0 || args[0] != want || strings.HasSuffix(args[0], string(filepath.Separator)+"clamav") {
		t.Fatalf("database args %#v want %s", args, want)
	}
}

func TestDownloadPathRejectsTraversal(t *testing.T) {
	if err := SafeDownloadPath("/api/v1/agent/signatures/../../etc/passwd"); err == nil {
		t.Fatal("traversal path was accepted")
	}
	if err := SafeDownloadPath("https://example.test/daily.cvd"); err == nil {
		t.Fatal("absolute URL was accepted")
	}
}

func withoutSystemDB(t *testing.T) {
	t.Helper()
	previous := systemSignaturePaths
	systemSignaturePaths = func() []string { return []string{filepath.Join(t.TempDir(), "missing.cvd")} }
	t.Cleanup(func() { systemSignaturePaths = previous })
}

func watchFreshclam(t *testing.T) func() bool {
	t.Helper()
	called := false
	previous := execCommand
	execCommand = func(time.Duration, string, ...string) (string, error) {
		called = true
		return "", exec.ErrNotFound
	}
	t.Cleanup(func() { execCommand = previous })
	return func() bool { return called }
}

func digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func bytes32(fill byte) []byte {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = fill
	}
	return raw
}
