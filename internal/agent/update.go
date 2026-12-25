package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/client"
)

const maxUpdateAttempts = 3

type updateGuard struct {
	TargetVersion string `json:"targetVersion"`
	Attempts      int    `json:"attempts"`
	LastFailureAt string `json:"lastFailureAt"`
}

type UpdateStatus struct {
	AgentVersion  string `json:"agentVersion"`
	TrayVersion   string `json:"trayVersion"`
	TargetVersion string `json:"targetVersion"`
	Status        string `json:"status"`
	Error         string `json:"error,omitempty"`
	UpdatedAt     string `json:"updatedAt,omitempty"`
}

type updateDownloader interface {
	DownloadUpdate(path string) ([]byte, error)
}

func VerifyUpdateBinary(data []byte, meta client.UpdateBinary) error {
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		return fmt.Errorf("the downloaded update is not a Windows executable")
	}
	if meta.Size > 0 && int64(len(data)) != meta.Size {
		return fmt.Errorf("the downloaded update size did not match the manifest")
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimSpace(meta.SHA256))
	if want == "" || got != want {
		return fmt.Errorf("the downloaded update hash did not match the manifest")
	}
	return nil
}

func UpdateStatusLabel(agentVersion, target, status, _ string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "downloading" || status == "applying" || status == "pending" {
		if target == "" {
			target = agentVersion
		}
		return "Updating to " + target + "..."
	}
	if agentVersion != "" && (target == "" || agentVersion == target) && (status == "" || status == "up_to_date" || status == "succeeded") {
		return "Up to date (" + agentVersion + ")"
	}
	if target != "" && agentVersion != target {
		return "Update available (" + target + ")"
	}
	if agentVersion != "" {
		return "Up to date (" + agentVersion + ")"
	}
	return "Update status unknown"
}

func ShouldApplyUpdate(agentVersion, trayVersion string, manifest client.UpdateManifest, dir string, now time.Time) bool {
	target := strings.TrimSpace(manifest.TargetVersion)
	if manifest.DesiredVersion != "" {
		target = strings.TrimSpace(manifest.DesiredVersion)
	}
	if target == "" {
		return false
	}
	if agentVersion == target && (trayVersion == "" || trayVersion == target) {
		return false
	}
	if manifest.RolloutMode == "paused" && !manifest.ForceUpdate {
		return false
	}
	if manifest.RolloutMode == "manual" && !manifest.ForceUpdate {
		return false
	}
	if manifest.RolloutMode != "auto" && manifest.RolloutMode != "manual" && manifest.RolloutMode != "paused" && !manifest.ForceUpdate {
		return false
	}
	return AllowUpdateAttempt(dir, target, now)
}

func AllowUpdateAttempt(dir, target string, now time.Time) bool {
	guard := loadUpdateGuard(dir)
	if guard.TargetVersion != target {
		return true
	}
	if guard.Attempts >= maxUpdateAttempts {
		return false
	}
	if guard.LastFailureAt == "" || guard.Attempts == 0 {
		return true
	}
	last, err := time.Parse(time.RFC3339, guard.LastFailureAt)
	if err != nil {
		return true
	}
	wait := time.Duration(1<<uint(guard.Attempts-1)) * time.Minute
	return !now.Before(last.Add(wait))
}

func RecordUpdateFailure(dir, target string, now time.Time) {
	guard := loadUpdateGuard(dir)
	if guard.TargetVersion != target {
		guard = updateGuard{TargetVersion: target}
	}
	guard.Attempts++
	guard.LastFailureAt = now.UTC().Format(time.RFC3339)
	_ = saveUpdateGuard(dir, guard)
}

func ClearUpdateGuard(dir string) {
	_ = os.Remove(filepath.Join(dir, "update-guard.json"))
}

func LoadUpdateStatus(dir string) UpdateStatus {
	raw, err := os.ReadFile(filepath.Join(dir, "update-status.json"))
	if err != nil {
		version := brand.Load().Version
		return UpdateStatus{AgentVersion: version, TrayVersion: version, TargetVersion: version, Status: "up_to_date"}
	}
	var status UpdateStatus
	if json.Unmarshal(raw, &status) != nil {
		version := brand.Load().Version
		return UpdateStatus{AgentVersion: version, Status: "up_to_date"}
	}
	if status.AgentVersion == "" {
		status.AgentVersion = brand.Load().Version
	}
	return status
}

func SaveUpdateStatus(dir string, status UpdateStatus) error {
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "update-status.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	return protectPath(path)
}

func SwapInstalledBinaries(installDir, stageDir string) error {
	for _, name := range []string{"usbcontrol-agent.exe", "PortCrest-Tray.exe"} {
		current := filepath.Join(installDir, name)
		staged := filepath.Join(stageDir, name)
		backup := current + ".prev"
		if _, err := os.Stat(staged); err != nil {
			return fmt.Errorf("staged %s is missing", name)
		}
		if _, err := os.Stat(current); err == nil {
			_ = os.Remove(backup)
			if err := os.Rename(current, backup); err != nil {
				return err
			}
		}
		if err := copyFile(staged, current); err != nil {
			_ = RestorePreviousBinaries(installDir)
			return err
		}
	}
	return nil
}

func RestorePreviousBinaries(installDir string) error {
	for _, name := range []string{"usbcontrol-agent.exe", "PortCrest-Tray.exe"} {
		current := filepath.Join(installDir, name)
		backup := current + ".prev"
		if _, err := os.Stat(backup); err != nil {
			continue
		}
		_ = os.Remove(current)
		if err := os.Rename(backup, current); err != nil {
			return err
		}
	}
	return nil
}

func MaybeApplyUpdate(dir string, state *State, remote updateDownloader, manifest *client.UpdateManifest) {
	if manifest == nil || state == nil {
		return
	}
	version := brand.Load().Version
	status := LoadUpdateStatus(dir)
	status.AgentVersion = version
	if status.TrayVersion == "" {
		status.TrayVersion = version
	}
	status.TargetVersion = manifest.TargetVersion
	if !ShouldApplyUpdate(version, status.TrayVersion, *manifest, dir, time.Now().UTC()) {
		if version == manifest.TargetVersion {
			status.Status = "up_to_date"
			status.Error = ""
			ClearUpdateGuard(dir)
		}
		_ = SaveUpdateStatus(dir, status)
		return
	}
	if manifest.Binaries.Agent.SHA256 == "" || manifest.Binaries.Tray.SHA256 == "" {
		return
	}
	status.Status = "downloading"
	_ = SaveUpdateStatus(dir, status)
	stage, err := stageUpdate(dir, remote, *manifest)
	if err != nil {
		RecordUpdateFailure(dir, manifest.TargetVersion, time.Now().UTC())
		status.Status = "failed"
		status.Error = err.Error()
		_ = SaveUpdateStatus(dir, status)
		fmt.Fprintf(os.Stderr, "client update: %s\n", err.Error())
		return
	}
	status.Status = "applying"
	_ = SaveUpdateStatus(dir, status)
	if err := applyDownloadedUpdate(dir, stage, *manifest); err != nil {
		RecordUpdateFailure(dir, manifest.TargetVersion, time.Now().UTC())
		status.Status = "failed"
		status.Error = err.Error()
		_ = SaveUpdateStatus(dir, status)
		fmt.Fprintf(os.Stderr, "client update: %s\n", err.Error())
		return
	}
}

func stageUpdate(dir string, remote updateDownloader, manifest client.UpdateManifest) (string, error) {
	stage := updateStageDir(manifest.TargetVersion)
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return "", err
	}
	if err := protectPath(stage); err != nil {
		return "", err
	}
	agentBytes, err := remote.DownloadUpdate(manifest.Binaries.Agent.Path)
	if err != nil {
		return "", err
	}
	if err := VerifyUpdateBinary(agentBytes, manifest.Binaries.Agent); err != nil {
		return "", err
	}
	trayBytes, err := remote.DownloadUpdate(manifest.Binaries.Tray.Path)
	if err != nil {
		return "", err
	}
	if err := VerifyUpdateBinary(trayBytes, manifest.Binaries.Tray); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(stage, "usbcontrol-agent.exe"), agentBytes, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(stage, "PortCrest-Tray.exe"), trayBytes, 0o700); err != nil {
		return "", err
	}
	_ = dir
	return stage, nil
}

func updateStageDir(version string) string {
	root := os.Getenv("ProgramData")
	if root == "" {
		root = os.TempDir()
	}
	safe := strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '.' || r == '-' {
			return r
		}
		return -1
	}, version)
	if safe == "" {
		safe = "unknown"
	}
	return filepath.Join(root, "PortCrest", "updates", safe)
}

func loadUpdateGuard(dir string) updateGuard {
	raw, err := os.ReadFile(filepath.Join(dir, "update-guard.json"))
	if err != nil {
		return updateGuard{}
	}
	var guard updateGuard
	_ = json.Unmarshal(raw, &guard)
	return guard
}

func saveUpdateGuard(dir string, guard updateGuard) error {
	raw, err := json.MarshalIndent(guard, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "update-guard.json"), raw, 0o600)
}

func copyFile(src, dest string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dest + ".new"
	if err := os.WriteFile(tmp, raw, 0o700); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(dest)
		if err := os.Rename(tmp, dest); err != nil {
			return err
		}
	}
	return nil
}
