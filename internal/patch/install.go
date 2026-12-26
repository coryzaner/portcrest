package patch

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Job struct {
	JobID      string   `json:"jobId"`
	Kind       string   `json:"kind"`
	Mode       string   `json:"mode"`
	PackageIDs []string `json:"packageIds"`
	KBs        []string `json:"kbs"`
	EndpointID string   `json:"endpointId"`
	TenantID   string   `json:"tenantId"`
	ExpiresAt  string   `json:"expiresAt"`
	Reboot     *struct {
		MaxDeferrals int `json:"maxDeferrals"`
	} `json:"reboot"`
	Package    *struct {
		ID               string   `json:"id"`
		StoredName       string   `json:"storedName"`
		SHA256           string   `json:"sha256"`
		Size             int64    `json:"size"`
		SilentArgs       []string `json:"silentArgs"`
		SuccessExitCodes []int    `json:"successExitCodes"`
		Extension        string   `json:"extension"`
		DownloadURL      string   `json:"downloadUrl"`
		DownloadVia      string   `json:"downloadVia"`
	} `json:"package"`
}

type Result struct {
	Status         string           `json:"status"`
	ExitCode       int              `json:"exitCode"`
	Detail         string           `json:"detail"`
	RebootRequired bool             `json:"rebootRequired"`
	Results        []map[string]any `json:"results"`
}

func RunJob(ctx context.Context, job Job, download func(Job) ([]byte, error), stagingDir string) Result {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
	}
	switch job.Kind {
	case "scan":
		inv := Collect(ctx)
		return Result{Status: "completed", Detail: fmt.Sprintf("inventory apps=%d updates=%d winget=%d", len(inv.Apps), len(inv.OSUpdates), len(inv.Winget)), RebootRequired: inv.RebootPending}
	case "package":
		return runPackage(ctx, job, download, stagingDir)
	default:
		if job.Mode == "wua" {
			rows, reboot, err := InstallOSUpdates(job.KBs)
			if err != nil {
				return Result{Status: "failed", Detail: err.Error(), RebootRequired: reboot, Results: rows}
			}
			return Result{Status: "completed", Detail: "windows update finished", RebootRequired: reboot, Results: rows}
		}
		return runWinget(ctx, job)
	}
}

func runWinget(ctx context.Context, job Job) Result {
	ids := job.PackageIDs
	if len(ids) == 0 {
		for _, row := range collectWinget(ctx) {
			ids = append(ids, row.ID)
		}
	}
	var results []map[string]any
	failed := false
	for _, id := range ids {
		args, err := WingetUpgradeArgs(id)
		if err != nil {
			return Result{Status: "failed", Detail: err.Error()}
		}
		cmd := exec.CommandContext(ctx, "winget", args...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			failed = true
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				code = 1
			}
		}
		results = append(results, map[string]any{"id": id, "exitCode": code, "output": clip(string(out), 400)})
	}
	status := "completed"
	if failed {
		status = "failed"
	}
	return Result{Status: status, Detail: "winget upgrade finished", Results: results, RebootRequired: rebootNeeded()}
}

func runPackage(ctx context.Context, job Job, download func(Job) ([]byte, error), stagingDir string) Result {
	if job.Package == nil {
		return Result{Status: "failed", Detail: "the job did not include a package"}
	}
	if _, err := ValidateStoredName(job.Package.StoredName); err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	var data []byte
	var err error
	if download != nil {
		data, err = download(job)
	} else if strings.HasPrefix(job.Package.DownloadURL, "https://") {
		data, err = downloadHTTPS(ctx, job.Package.DownloadURL)
	} else {
		return Result{Status: "failed", Detail: "the package download URL was rejected"}
	}
	if err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	if err := VerifySHA256(data, job.Package.SHA256); err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	path, err := StageInstaller(stagingDir, job.Package.StoredName, data, job.Package.SHA256)
	if err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	defer os.Remove(path)
	if err := ValidateInstallerPath(path, stagingDir, job.Package.StoredName); err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	staged, err := os.ReadFile(path)
	if err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	if err := VerifySHA256(staged, job.Package.SHA256); err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	name, args, err := packageExec(path, job.Package.Extension, job.Package.SilentArgs)
	if err != nil {
		return Result{Status: "failed", Detail: err.Error()}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	out, runErr := cmd.CombinedOutput()
	code := 0
	if runErr != nil {
		if exit, ok := runErr.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else {
			return Result{Status: "failed", Detail: runErr.Error()}
		}
	}
	ok := false
	success := job.Package.SuccessExitCodes
	if len(success) == 0 {
		success = []int{0, 3010}
	}
	for _, item := range success {
		if item == code {
			ok = true
			break
		}
	}
	status := "failed"
	if ok {
		status = "completed"
	}
	return Result{Status: status, ExitCode: code, Detail: clip(string(out), 400), RebootRequired: code == 3010 || rebootNeeded()}
}

func packageExec(path, ext string, args []string) (string, []string, error) {
	clean, err := ValidateInstallArgv(args)
	if err != nil {
		return "", nil, err
	}
	switch strings.ToLower(ext) {
	case ".msi", "msi":
		return "msiexec.exe", append([]string{"/i", path, "/qn"}, clean...), nil
	case ".msix", "msix", ".msixbundle", "msixbundle":
		msix, err := MsixArgs(path)
		if err != nil {
			return "", nil, err
		}
		return "powershell.exe", msix, nil
	default:
		return path, clean, nil
	}
}

func downloadHTTPS(ctx context.Context, raw string) ([]byte, error) {
	if !strings.HasPrefix(raw, "https://") {
		return nil, fmt.Errorf("package downloads require HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("package download failed")
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

func rebootNeeded() bool {
	_, reboot := collectOSUpdates()
	return reboot
}

func clip(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}
