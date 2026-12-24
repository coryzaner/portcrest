package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ScanPath runs the external scanner. ClamAV and YARA stay separate processes.
// An empty path, a sysfs path, a missing engine, or a stale database is not clean.
func ScanPath(path, mode string, maxAge time.Duration, yaraRules string, yaraEnabled bool) Result {
	started := time.Now()
	if path == "" || strings.HasPrefix(path, "/sys") || strings.Contains(path, "..") {
		return Result{Result: "incomplete", Engine: "none", Detections: []Detection{}}
	}
	if forceOpenSource(mode) {
		return finish(ScanPathOpenSource(path, maxAge, yaraRules, yaraEnabled), started)
	}
	primary := Probe{Name: "clamav", Missing: true}
	var fallback *Probe
	if runtime.GOOS == "windows" {
		primary = defenderProbe(path)
		if usable(primary) == nil {
			clam := clamProbe(path, maxAge)
			fallback = &clam
			primary = clam
			fallback = nil
		}
	} else {
		primary = clamProbe(path, maxAge)
	}
	var yara *Probe
	if yaraEnabled {
		probe := yaraProbe(path, yaraRules)
		yara = &probe
	}
	result := Decide(primary, fallback, yara, maxAge)
	return finish(result, started)
}

// ScanPathOpenSource runs only ClamAV (clamdscan, then clamscan) and optional YARA.
// Defender is not a substitute. A missing engine, timeout, or stale database is not clean.
func ScanPathOpenSource(path string, maxAge time.Duration, yaraRules string, yaraEnabled bool) Result {
	started := time.Now()
	if path == "" || strings.HasPrefix(path, "/sys") || strings.Contains(path, "..") {
		return Result{Result: "incomplete", Engine: "none", Detections: []Detection{}}
	}
	primary := clamProbe(path, maxAge)
	var yara *Probe
	if yaraEnabled {
		probe := yaraProbe(path, yaraRules)
		yara = &probe
	}
	return finish(Decide(primary, nil, yara, maxAge), started)
}

func forceOpenSource(mode string) bool {
	return mode == "open-source" || mode == "clamav"
}

func finish(result Result, started time.Time) Result {
	result.DurationMs = time.Since(started).Milliseconds()
	if result.Detections == nil {
		result.Detections = []Detection{}
	}
	return result
}

func defenderProbe(path string) Probe {
	status, err := run(15*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-MpComputerStatus | Format-List AntivirusEnabled,AMRunningMode,AntivirusSignatureLastUpdated,AntivirusSignatureVersion")
	probe := Probe{Name: "defender", Missing: err != nil}
	if err != nil {
		return probe
	}
	passive, disabled, third, updated, version, ok := ParseDefenderStatus(status)
	probe.Passive = passive
	probe.Disabled = disabled || !ok
	probe.ThirdParty = third
	probe.Version = version
	probe.SignatureVersion = version
	if !updated.IsZero() {
		probe.SignatureKnown = true
		probe.SignatureAge = time.Since(updated)
	}
	if usable(probe) == nil {
		return probe
	}
	stdout, err := run(2*time.Minute, "powershell.exe", DefenderArgs(path)...)
	probe.Stdout = stdout
	if err != nil {
		probe.TimedOut = strings.Contains(strings.ToLower(err.Error()), "timeout") || strings.Contains(err.Error(), "killed")
		probe.ExitCode = 1
	}
	event, eventErr := run(15*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 8 | Where-Object { $_.Id -eq 1001 -and $_.TimeCreated -gt (Get-Date).AddMinutes(-15) } | Select-Object -First 1 | Format-List Id")
	probe.OperationalOK = eventErr == nil && strings.Contains(event, "1001")
	return probe
}

var lookPath = exec.LookPath

func clamProbe(path string, maxAge time.Duration) Probe {
	if _, managed, _ := managedDatabaseFile(); managed {
		return managedClamProbe(path, maxAge)
	}
	binary, baseArgs, err := clamCommand()
	probe := Probe{Name: "clamav", Missing: err != nil}
	if err != nil {
		return probe
	}
	age, known := refreshSignatures(time.Now())
	probe.SignatureKnown = known
	probe.SignatureAge = age
	probe = ApplyLocalFreshness(probe, SignatureDirectory(), time.Now())
	if probe.SignatureKnown && maxAge > 0 && probe.SignatureAge > maxAge {
		return probe
	}
	bundleVersion := probe.SignatureVersion
	stdout, err := run(2*time.Minute, binary, append(baseArgs, path)...)
	probe.Stdout = stdout
	files, found := ParseClamAV(stdout)
	probe.FilesScanned = files
	probe.Detections = HashDetections(path, found)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			probe.TimedOut = true
		}
		if len(found) > 0 {
			probe.ExitCode = 1
		} else {
			probe.ExitCode = 2
		}
	}
	if version, err := run(5*time.Second, binary, "--version"); err == nil {
		probe.Version = strings.TrimSpace(version)
		if bundleVersion == "" {
			probe.SignatureVersion = probe.Version
		}
	}
	return probe
}

func yaraProbe(path, rules string) Probe {
	probe := Probe{Name: "yara", SignatureKnown: true, SignatureAge: time.Hour}
	rulesFile := ""
	if strings.TrimSpace(rules) == "" {
		if local, ok := VerifiedEngine(SignatureDirectory(), "yara"); ok {
			rulesFile = filepath.Join(engineHome(SignatureDirectory(), "yara"), local.Filename)
			probe = ApplyLocalFreshness(probe, SignatureDirectory(), time.Now())
		}
	}
	binary, err := exec.LookPath("yara")
	if err != nil || (strings.TrimSpace(rules) == "" && rulesFile == "") {
		probe.Missing = true
		probe.SignatureKnown = false
		return probe
	}
	rulesPath := rulesFile
	if rulesPath == "" {
		file, err := os.CreateTemp("", "usbcontrol-yara-*.yar")
		if err != nil {
			probe.Missing = true
			return probe
		}
		defer os.Remove(file.Name())
		_ = file.Chmod(0o600)
		if _, err := file.WriteString(rules); err != nil {
			probe.Missing = true
			file.Close()
			return probe
		}
		file.Close()
		rulesPath = file.Name()
	}
	stdout, err := run(2*time.Minute, binary, YaraArgs(rulesPath, path)...)
	probe.Detections = HashDetections(path, ParseYARA(stdout))
	if err != nil && len(probe.Detections) == 0 {
		probe.ExitCode = 1
	}
	return probe
}

func managedClamProbe(path string, maxAge time.Duration) Probe {
	probe := ApplyLocalFreshness(Probe{Name: "clamav"}, SignatureDirectory(), time.Now())
	if !probe.SignatureKnown || (maxAge > 0 && probe.SignatureAge > maxAge) {
		return probe
	}
	binary, baseArgs, err := clamCommand()
	if err != nil {
		probe.Missing = true
		return probe
	}
	stdout, err := run(2*time.Minute, binary, append(baseArgs, path)...)
	probe.Stdout = stdout
	files, found := ParseClamAV(stdout)
	probe.FilesScanned = files
	probe.Detections = HashDetections(path, found)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			probe.TimedOut = true
		}
		if len(found) > 0 {
			probe.ExitCode = 1
		} else {
			probe.ExitCode = 2
		}
	}
	return probe
}

// clamCommand prefers clamdscan only when no managed bundle is present.
// A verified server bundle always uses clamscan and that exact file.
func clamCommand() (string, []string, error) {
	if file, managed, verified := managedDatabaseFile(); managed {
		if !verified || file == "" {
			return "", nil, exec.ErrNotFound
		}
		path, err := lookPath("clamscan")
		if err != nil {
			return "", nil, err
		}
		return path, []string{"--database=" + file, "--no-summary"}, nil
	}
	if path, err := lookPath("clamdscan"); err == nil {
		return path, []string{"--fdpass", "--no-summary"}, nil
	}
	if path, err := lookPath("clamscan"); err == nil {
		return path, []string{"--no-summary"}, nil
	}
	return "", nil, exec.ErrNotFound
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), ctx.Err()
	}
	return string(out), err
}
