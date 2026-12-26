package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/patch"
	"usbcontrol.dev/agent/internal/platform"
)

type rebootState struct {
	Required      bool      `json:"required"`
	Detail        string    `json:"detail"`
	DeferUntil    time.Time `json:"deferUntil"`
	DeferralCount int       `json:"deferralCount"`
	MaxDeferrals  int       `json:"maxDeferrals"`
}

func syncPatches(dir string, remote *client.Client, jobs []client.PatchJob) {
	defer RecoverPanic(nil, "patch inventory")
	if remote == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	inventory := collectPatchInventory(ctx)
	_ = remote.ReportPatchInventory(inventory)
	platform.PatchPostureFlags = patchFlags(inventory)
	if len(jobs) == 0 {
		fetched, err := remote.PatchJobs()
		if err == nil {
			jobs = fetched
		}
	}
	for _, item := range jobs {
		runPatchJob(dir, remote, item)
	}
}

func runPatchJob(dir string, remote *client.Client, item client.PatchJob) {
	state, err := Load(dir)
	if err != nil {
		return
	}
	job, err := VerifySignedPatchJob(item, decodeKey(state.SigningKey), state.EndpointID, time.Now().UTC())
	if err != nil {
		return
	}
	staging := filepath.Join(dir, "staging")
	result := patch.RunJob(context.Background(), job, func(job patch.Job) ([]byte, error) {
		if job.Package != nil && job.Package.DownloadURL != "" && job.Package.DownloadVia != "local" {
			return patchDownload(remote, job.Package.DownloadURL)
		}
		if job.Package != nil {
			return remote.DownloadPatchPackage(job.Package.ID)
		}
		return nil, errString("missing package")
	}, staging)
	_ = remote.ReportPatchResult(map[string]any{
		"jobId": job.JobID, "status": result.Status, "exitCode": result.ExitCode,
		"detail": result.Detail, "rebootRequired": result.RebootRequired, "results": result.Results,
	})
	if result.RebootRequired {
		max := 3
		if job.Reboot != nil && job.Reboot.MaxDeferrals >= 0 {
			max = job.Reboot.MaxDeferrals
		}
		_ = saveRebootState(dir, rebootState{Required: true, Detail: "A patch finished and this computer needs a restart.", MaxDeferrals: max})
	}
}

func patchDownload(remote *client.Client, raw string) ([]byte, error) {
	if strings.HasPrefix(raw, "/") && remote != nil {
		raw = strings.TrimRight(remote.Server, "/") + raw
	}
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://127.0.0.1") && !strings.HasPrefix(raw, "http://localhost") {
		return nil, fmt.Errorf("package downloads require HTTPS")
	}
	resp, err := http.Get(raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return nil, fmt.Errorf("package download failed")
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

func patchFlags(inventory patch.Inventory) []string {
	var flags []string
	critical := 0
	important := 0
	oldest := 0
	now := time.Now().UTC()
	for _, update := range inventory.OSUpdates {
		switch strings.ToLower(update.Severity) {
		case "critical":
			critical++
			if published, err := time.Parse(time.RFC3339, update.PublishedAt); err == nil {
				days := int(now.Sub(published).Hours() / 24)
				if days > oldest {
					oldest = days
				}
			}
		case "important":
			important++
		}
	}
	if critical > 0 {
		flags = append(flags, "missing-critical-patches")
	}
	if important > 0 {
		flags = append(flags, "missing-important-patches")
	}
	if critical > 0 && oldest > 7 {
		flags = append(flags, "critical-patches-overdue")
	}
	if inventory.RebootPending {
		flags = append(flags, "reboot-pending")
	}
	return flags
}

func rebootPath(dir string) string { return filepath.Join(dir, "reboot.json") }

func saveRebootState(dir string, state rebootState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return os.WriteFile(rebootPath(dir), raw, 0o600)
}

func loadRebootStateRaw(dir string) rebootState {
	raw, err := os.ReadFile(rebootPath(dir))
	if err != nil {
		return rebootState{}
	}
	var state rebootState
	_ = json.Unmarshal(raw, &state)
	return state
}

func loadRebootState(dir string) rebootState {
	state := loadRebootStateRaw(dir)
	if state.Required && !state.DeferUntil.IsZero() && time.Now().Before(state.DeferUntil) {
		state.Required = false
	}
	return state
}

func snoozeReboot(dir string, hours int) error {
	state := loadRebootStateRaw(dir)
	if !state.Required {
		return errString("no patch reboot is pending")
	}
	if state.DeferralCount >= state.MaxDeferrals {
		return errString("the administrator reboot deferral limit has been reached")
	}
	if hours != 1 && hours != 4 {
		hours = 1
	}
	state.Required = true
	state.DeferralCount++
	state.DeferUntil = time.Now().Add(time.Duration(hours) * time.Hour)
	return saveRebootState(dir, state)
}
