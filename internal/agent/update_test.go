package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/client"
)

type stubUpdateDownloader struct {
	agent []byte
	tray  []byte
}

func (s stubUpdateDownloader) DownloadUpdate(path string) ([]byte, error) {
	if strings.Contains(path, "tray") {
		return s.tray, nil
	}
	return s.agent, nil
}

func peBytes(label string) []byte {
	return append([]byte("MZ"), []byte(label)...)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func prepareStageOrSkip(t *testing.T, dataDir, version string) string {
	t.Helper()
	stage, err := prepareUpdateStage(dataDir, version)
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows update path lockdown requires SYSTEM or Administrator: " + err.Error())
		}
		t.Fatal(err)
	}
	return stage
}

func TestVerifyUpdateBinaryRejectsBadHashSizeAndNonPE(t *testing.T) {
	good := append([]byte("MZ"), []byte("portcrest-agent")...)
	sum := sha256.Sum256(good)
	meta := client.UpdateBinary{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(good)), Path: "/api/v1/agent/update/binary/agent"}
	if err := VerifyUpdateBinary(good, meta); err != nil {
		t.Fatal(err)
	}
	badHash := meta
	badHash.SHA256 = hex.EncodeToString(sha256.New().Sum(nil))
	if err := VerifyUpdateBinary(good, badHash); err == nil {
		t.Fatal("expected hash mismatch")
	}
	badSize := meta
	badSize.Size = int64(len(good) + 1)
	if err := VerifyUpdateBinary(good, badSize); err == nil {
		t.Fatal("expected size mismatch")
	}
	plain := []byte("not-pe")
	plainSum := sha256.Sum256(plain)
	if err := VerifyUpdateBinary(plain, client.UpdateBinary{SHA256: hex.EncodeToString(plainSum[:]), Size: int64(len(plain)), Path: meta.Path}); err == nil {
		t.Fatal("expected non-PE rejection")
	}
}

func TestSafeUpdateDownloadPathRejectsTraversalAndAbsoluteURLs(t *testing.T) {
	if err := client.SafeUpdatePath("/api/v1/agent/update/binary/agent"); err != nil {
		t.Fatal(err)
	}
	if err := client.SafeUpdatePath("/api/v1/agent/update/binary/tray"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/v1/agent/update/binary/../agent",
		"/api/v1/agent/update/binary/agent.exe",
		"https://evil.example/agent",
		"/api/v1/agent/update/binary/setup",
		"/downloads/usbcontrol-agent.exe",
	} {
		if err := client.SafeUpdatePath(path); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
}

func TestUpdateLoopGuardStopsAfterThreeFailures(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if !AllowUpdateAttempt(dir, "2612.5", now) {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		RecordUpdateFailure(dir, "2612.5", now)
		now = now.Add(time.Duration(1<<i) * time.Minute)
	}
	if AllowUpdateAttempt(dir, "2612.5", now.Add(24*time.Hour)) {
		t.Fatal("fourth attempt for the same target must be blocked")
	}
	if !AllowUpdateAttempt(dir, "2612.6", now) {
		t.Fatal("a new target version should reset the guard")
	}
}

func TestShouldApplyUpdateHonorsPauseManualPushAndBackoff(t *testing.T) {
	dir := t.TempDir()
	manifest := client.UpdateManifest{
		TargetVersion: "2612.5",
		RolloutMode:   "auto",
		Binaries: client.UpdateBinaries{
			Agent: client.UpdateBinary{SHA256: "aa", Size: 2, Path: "/api/v1/agent/update/binary/agent"},
			Tray:  client.UpdateBinary{SHA256: "bb", Size: 2, Path: "/api/v1/agent/update/binary/tray"},
		},
	}
	if !ShouldApplyUpdate("2612.2", "2612.2", manifest, dir, time.Now().UTC()) {
		t.Fatal("auto rollout should update an older agent")
	}
	manifest.RolloutMode = "paused"
	if ShouldApplyUpdate("2612.2", "2612.2", manifest, dir, time.Now().UTC()) {
		t.Fatal("paused rollout must not update")
	}
	manifest.RolloutMode = "manual"
	if ShouldApplyUpdate("2612.2", "2612.2", manifest, dir, time.Now().UTC()) {
		t.Fatal("manual rollout waits for a push")
	}
	manifest.ForceUpdate = true
	manifest.DesiredVersion = "2612.5"
	if !ShouldApplyUpdate("2612.2", "2612.2", manifest, dir, time.Now().UTC()) {
		t.Fatal("a portal push should update even in manual mode")
	}
	if ShouldApplyUpdate("2612.5", "2612.5", manifest, dir, time.Now().UTC()) {
		t.Fatal("already current endpoints stay put")
	}
}

func TestApplyStagedBinariesSwapsAndRollsBack(t *testing.T) {
	root := t.TempDir()
	install := filepath.Join(root, "install")
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(install, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	oldAgent := append([]byte("MZ"), []byte("old-agent")...)
	oldTray := append([]byte("MZ"), []byte("old-tray")...)
	newAgent := append([]byte("MZ"), []byte("new-agent")...)
	newTray := append([]byte("MZ"), []byte("new-tray")...)
	if err := os.WriteFile(filepath.Join(install, "usbcontrol-agent.exe"), oldAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(install, "PortCrest-Tray.exe"), oldTray, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "usbcontrol-agent.exe"), newAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "PortCrest-Tray.exe"), newTray, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SwapInstalledBinaries(install, stage); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(install, "usbcontrol-agent.exe"))
	if string(got) != string(newAgent) {
		t.Fatalf("agent was not swapped: %q", got)
	}
	prev, err := os.ReadFile(filepath.Join(install, "usbcontrol-agent.exe.prev"))
	if err != nil || string(prev) != string(oldAgent) {
		t.Fatalf("missing agent backup: %v %q", err, prev)
	}
	if err := RestorePreviousBinaries(install); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(filepath.Join(install, "usbcontrol-agent.exe"))
	if string(restored) != string(oldAgent) {
		t.Fatalf("rollback failed: %q", restored)
	}
}

func TestUpdateStatusLabel(t *testing.T) {
	if got := UpdateStatusLabel("2612.5", "2612.5", "up_to_date", ""); got != "Up to date (2612.5)" {
		t.Fatalf("%s", got)
	}
	if got := UpdateStatusLabel("2612.2", "2612.5", "applying", ""); got != "Updating to 2612.5..." {
		t.Fatalf("%s", got)
	}
}

func TestUpdateStageDirUsesProtectedDataDir(t *testing.T) {
	dataDir := t.TempDir()
	stage, err := updateStageDir(dataDir, "2612.5")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dataDir, "updates", "2612.5")
	if stage != want {
		t.Fatalf("stage dir = %q, want %q", stage, want)
	}
	if strings.Contains(stage, string(os.PathSeparator)+"PortCrest"+string(os.PathSeparator)) {
		t.Fatalf("stage dir fell back to an unprotected ProgramData sibling: %s", stage)
	}
	if _, err := updateStageDir("", "2612.5"); err == nil {
		t.Fatal("empty data dir must not fall back to ProgramData")
	}

	agent := peBytes("staged-agent")
	tray := peBytes("staged-tray")
	manifest := client.UpdateManifest{
		TargetVersion: "2612.5",
		Binaries: client.UpdateBinaries{
			Agent: client.UpdateBinary{SHA256: sha256Hex(agent), Size: int64(len(agent)), Path: "/api/v1/agent/update/binary/agent"},
			Tray:  client.UpdateBinary{SHA256: sha256Hex(tray), Size: int64(len(tray)), Path: "/api/v1/agent/update/binary/tray"},
		},
	}
	if runtime.GOOS == "windows" {
		if _, err := prepareUpdateStage(dataDir, "2612.5"); err != nil {
			t.Skip("Windows update path lockdown requires SYSTEM or Administrator: " + err.Error())
		}
	}
	got, err := stageUpdate(dataDir, stubUpdateDownloader{agent: agent, tray: tray}, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("staged update at %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(want, "usbcontrol-agent.exe")); err != nil {
		t.Fatal(err)
	}
}

func TestReverifyStagedBinaryBlocksSwapOnHashMismatch(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	install := filepath.Join(root, "install")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(install, 0o700); err != nil {
		t.Fatal(err)
	}
	stage := prepareStageOrSkip(t, dataDir, "2612.5")
	oldAgent := peBytes("old-agent")
	oldTray := peBytes("old-tray")
	newAgent := peBytes("new-agent")
	newTray := peBytes("new-tray")
	if err := os.WriteFile(filepath.Join(install, "usbcontrol-agent.exe"), oldAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(install, "PortCrest-Tray.exe"), oldTray, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "usbcontrol-agent.exe"), newAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "PortCrest-Tray.exe"), newTray, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ReverifyStagedFile(filepath.Join(stage, "usbcontrol-agent.exe"), sha256Hex(newAgent)); err != nil {
		t.Fatal(err)
	}
	tampered := peBytes("tampered-agent")
	if err := os.WriteFile(filepath.Join(stage, "usbcontrol-agent.exe"), tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ReverifyStagedFile(filepath.Join(stage, "usbcontrol-agent.exe"), sha256Hex(newAgent)); err == nil {
		t.Fatal("tampered staged agent must fail SHA-256 re-verification")
	}
	if err := ApplyPendingUpdate(install, dataDir, stage, "2612.5", sha256Hex(newAgent), sha256Hex(newTray)); err == nil {
		t.Fatal("hash mismatch must block apply-update")
	}
	gotAgent, _ := os.ReadFile(filepath.Join(install, "usbcontrol-agent.exe"))
	gotTray, _ := os.ReadFile(filepath.Join(install, "PortCrest-Tray.exe"))
	if string(gotAgent) != string(oldAgent) || string(gotTray) != string(oldTray) {
		t.Fatalf("installed binaries changed after failed re-verification: %q %q", gotAgent, gotTray)
	}
}

func TestPartialSwapRollsBackFirstBinary(t *testing.T) {
	root := t.TempDir()
	install := filepath.Join(root, "install")
	stage := filepath.Join(root, "stage")
	if err := os.MkdirAll(install, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	oldAgent := peBytes("old-agent")
	oldTray := peBytes("old-tray")
	newAgent := peBytes("new-agent")
	if err := os.WriteFile(filepath.Join(install, "usbcontrol-agent.exe"), oldAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(install, "PortCrest-Tray.exe"), oldTray, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "usbcontrol-agent.exe"), newAgent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SwapInstalledBinaries(install, stage); err == nil {
		t.Fatal("missing tray binary must fail the swap")
	}
	gotAgent, _ := os.ReadFile(filepath.Join(install, "usbcontrol-agent.exe"))
	gotTray, _ := os.ReadFile(filepath.Join(install, "PortCrest-Tray.exe"))
	if string(gotAgent) != string(oldAgent) {
		t.Fatalf("first binary was not restored after partial swap: %q", gotAgent)
	}
	if string(gotTray) != string(oldTray) {
		t.Fatalf("tray binary changed after partial swap: %q", gotTray)
	}
}

func TestShouldApplyUpdateRejectsYYMMDowngradeUnlessForced(t *testing.T) {
	dir := t.TempDir()
	manifest := client.UpdateManifest{
		TargetVersion: "2612.2",
		RolloutMode:   "auto",
		Binaries: client.UpdateBinaries{
			Agent: client.UpdateBinary{SHA256: "aa", Size: 2, Path: "/api/v1/agent/update/binary/agent"},
			Tray:  client.UpdateBinary{SHA256: "bb", Size: 2, Path: "/api/v1/agent/update/binary/tray"},
		},
	}
	if ShouldApplyUpdate("2612.5", "2612.5", manifest, dir, time.Now().UTC()) {
		t.Fatal("a stale 2612.2 manifest must not downgrade a 2612.5 agent")
	}
	if !ShouldApplyUpdate("2612.2", "2612.2", client.UpdateManifest{TargetVersion: "2612.5", RolloutMode: "auto"}, dir, time.Now().UTC()) {
		t.Fatal("2612.5 must be newer than 2612.2")
	}
	manifest.ForceUpdate = true
	if !ShouldApplyUpdate("2612.5", "2612.5", manifest, dir, time.Now().UTC()) {
		t.Fatal("an explicit force flag may apply an older manifest")
	}
}

func TestShouldApplyUpdateTreatsSemverAndDisplayVersionsAsCurrent(t *testing.T) {
	dir := t.TempDir()
	manifest := client.UpdateManifest{TargetVersion: "2612.13.0", RolloutMode: "auto"}
	if ShouldApplyUpdate("2612.13", "2612.13", manifest, dir, time.Now().UTC()) {
		t.Fatal("2612.13.0 is the same product version as 2612.13 and must not restage updates\\2612.13")
	}
	if ShouldApplyUpdate("2612.13.0", "2612.13", client.UpdateManifest{TargetVersion: "2612.13", RolloutMode: "auto"}, dir, time.Now().UTC()) {
		t.Fatal("display version 2612.13 must match a 2612.13.0 agent")
	}
}
