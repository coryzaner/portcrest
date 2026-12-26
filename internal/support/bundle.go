package support

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/logfile"
)

var secretKey = regexp.MustCompile(`(?i)(token|secret|password|passwd|pin|unlock|private|authorization|keypem|certpem|capem|signing|devicekey|bearer|^code$)`)

// BundleInput is the sanitized material written into a support zip.
// Destination must be a directory the caller already chose; IPC never supplies
// an arbitrary source path.
type BundleInput struct {
	DataDir     string
	Destination string
	TrayLog     string
	Snapshot    []byte
}

func SafeJoin(root, name string) (string, error) {
	root = filepath.Clean(root)
	if root == "" {
		return "", fmt.Errorf("destination is required")
	}
	clean := filepath.Clean(strings.ReplaceAll(name, "\\", "/"))
	if clean == "." || clean == "" {
		return "", fmt.Errorf("path was rejected")
	}
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") || strings.Contains(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path was rejected")
	}
	joined := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, joined)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("path was rejected")
	}
	return joined, nil
}

func RedactText(message string) string {
	return logfile.Redact(message)
}

func RedactJSON(raw []byte) []byte {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return []byte(logfile.Redact(string(raw)))
	}
	cleaned := redactValue("", value)
	out, err := json.MarshalIndent(cleaned, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return out
}

func redactValue(key string, value any) any {
	if secretKey.MatchString(strings.ReplaceAll(key, "_", "")) || secretKey.MatchString(key) {
		return "[redacted]"
	}
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for child, item := range typed {
			out[child] = redactValue(child, item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactValue(key, item)
		}
		return out
	case string:
		return logfile.Redact(typed)
	default:
		return value
	}
}

func WriteBundle(input BundleInput) (string, error) {
	dest := strings.TrimSpace(input.Destination)
	if dest == "" {
		return "", fmt.Errorf("destination is required")
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return "", err
	}
	name := "PortCrest-support-" + time.Now().Format("20060102-150405") + ".zip"
	path, err := SafeJoin(dest, name)
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	zw := zip.NewWriter(file)
	defer zw.Close()

	add := func(entry, body string) error {
		if _, err := SafeJoin("bundle", entry); err != nil {
			return err
		}
		w, err := zw.Create(entry)
		if err != nil {
			return err
		}
		_, err = w.Write([]byte(body))
		return err
	}

	if len(input.Snapshot) > 0 {
		if err := add("diagnostics.json", string(RedactJSON(input.Snapshot))); err != nil {
			return "", err
		}
	}
	if strings.TrimSpace(input.TrayLog) != "" {
		if err := add("tray.log", RedactText(input.TrayLog)); err != nil {
			return "", err
		}
	}
	if dir := strings.TrimSpace(input.DataDir); dir != "" {
		seen := map[string]bool{}
		for _, item := range []struct{ src, dest string }{
			{filepath.Join(dir, "runtime.json"), "runtime.json"},
			{filepath.Join(dir, "activity.json"), "activity.json"},
			{filepath.Join(dir, "scan-status.json"), "scan-status.json"},
			{filepath.Join(dir, "update-status.json"), "update-status.json"},
			{filepath.Join(dir, "logs", "agent.log"), "agent.log"},
			{filepath.Join(dir, "logs", "agent-stderr.log"), "agent-stderr.log"},
			{logfile.AgentLogPath(), "agent.log"},
			{logfile.AgentStderrPath(dir), "agent-stderr.log"},
		} {
			if seen[item.dest] {
				continue
			}
			raw, err := os.ReadFile(item.src)
			if err != nil {
				continue
			}
			seen[item.dest] = true
			body := RedactText(string(raw))
			if strings.HasSuffix(item.dest, ".json") {
				body = string(RedactJSON(raw))
			}
			if err := add(item.dest, body); err != nil {
				return "", err
			}
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
			// state.json is DPAPI-sealed on Windows; never copy the blob. Record only that it exists.
			_ = raw
			_ = add("state-present.txt", "Local agent state is present and was omitted because it holds credentials.\n")
		}
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return path, nil
}

func UserBundleDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return os.TempDir()
	}
	downloads := filepath.Join(home, "Downloads")
	if info, err := os.Stat(downloads); err == nil && info.IsDir() {
		return downloads
	}
	desktop := filepath.Join(home, "Desktop")
	if info, err := os.Stat(desktop); err == nil && info.IsDir() {
		return desktop
	}
	return home
}
