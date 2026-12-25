package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/forensics"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

const stopAuthTTL = 2 * time.Minute
const forensicWalkLimit = 200

func captureForensics(dir string, doc policy.Document, devices []platform.Observed, subjects []policy.AccessUser, grants []policy.Grant, computer policy.AccessComputer, now time.Time) []map[string]any {
	settings := forensics.Normalize(forensics.Settings{
		Enabled: doc.Forensics.Enabled, ShadowCopy: doc.Forensics.ShadowCopy,
		MaxFileBytes: doc.Forensics.MaxFileBytes, RetentionFiles: doc.Forensics.RetentionFiles, RetentionBytes: doc.Forensics.RetentionBytes,
	})
	if !settings.Enabled {
		return nil
	}
	user := ""
	for _, subject := range subjects {
		if subject.Locked {
			continue
		}
		user = firstNonEmptyAgent(subject.UPN, subject.Name, subject.SID)
		if user != "" {
			break
		}
	}
	seen := loadForensicSeen(dir)
	var out []map[string]any
	for _, effect := range platform.Effects(doc, grants, devices, now, subjects, computer) {
		if effect.Decision.Action == policy.Block || (effect.Device.Class != "storage" && effect.Device.Class != "volume") {
			continue
		}
		for _, root := range forensicRoots(effect.Device) {
			_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
				if walkErr != nil || entry == nil {
					return nil
				}
				if entry.Type()&os.ModeSymlink != 0 {
					if entry.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if entry.IsDir() {
					return nil
				}
				if len(out) >= forensicWalkLimit {
					return filepath.SkipAll
				}
				record, err := forensics.Capture(dir, path, user, effect.Device.Serial, settings, now)
				if err != nil || record.SHA256 == "" {
					return nil
				}
				key := record.SHA256 + "|" + record.Name + "|" + record.Serial
				if seen[key] {
					return nil
				}
				seen[key] = true
				out = append(out, map[string]any{
					"sha256": record.SHA256, "name": record.Name, "size": record.Size, "user": record.User,
					"serial": record.Serial, "timestamp": record.Timestamp, "copied": record.Copied,
				})
				return nil
			})
		}
	}
	return out
}

func forensicRoots(device platform.Observed) []string {
	var out []string
	seen := map[string]bool{}
	for _, path := range append([]string{device.Mount}, device.Mounts...) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	return out
}

func loadForensicSeen(dir string) map[string]bool {
	seen := map[string]bool{}
	raw, err := os.ReadFile(filepath.Join(dir, "forensics.jsonl"))
	if err != nil {
		return seen
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sha := jsonField(line, "sha256")
		name := jsonField(line, "name")
		serial := jsonField(line, "serial")
		if sha != "" {
			seen[sha+"|"+name+"|"+serial] = true
		}
	}
	return seen
}

func jsonField(line, key string) string {
	needle := `"` + key + `":"`
	start := strings.Index(line, needle)
	if start < 0 {
		return ""
	}
	rest := line[start+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func flushBreakGlass(dir string, state *State, remote *client.Client) {
	if state == nil || remote == nil || len(state.PendingBreakGlass) == 0 {
		return
	}
	kept := make([]string, 0, len(state.PendingBreakGlass))
	for _, token := range state.PendingBreakGlass {
		if err := remote.ReportBreakGlass(token); err != nil {
			kept = append(kept, token)
		}
	}
	state.PendingBreakGlass = kept
	_ = Save(dir, *state)
}

func localAuthorizeStop(dir string, req ipc.Request) ipc.Response {
	if err := AuthorizeStop(dir, req.PIN); err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	return ipc.Response{OK: true, Detail: "Stop authorized."}
}

func AuthorizeStop(dir, pin string) error {
	state, err := Load(dir)
	if err != nil {
		return err
	}
	if strings.TrimSpace(state.UninstallPINHash) == "" {
		return writeStopAuth(dir)
	}
	if !VerifyUninstallPIN(pin, state.UninstallPINHash) {
		_ = clientFrom(dir, state).ReportTamper(pin)
		return errString("the uninstall PIN was rejected")
	}
	return writeStopAuth(dir)
}

func StopAuthorized(dir string) bool {
	state, err := Load(dir)
	if err != nil {
		return false
	}
	if strings.TrimSpace(state.UninstallPINHash) == "" {
		return true
	}
	raw, err := os.ReadFile(stopAuthPath(dir))
	if err != nil {
		_ = clientFrom(dir, state).ReportTamper("")
		return false
	}
	unix, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || time.Now().UTC().Unix()-unix > int64(stopAuthTTL.Seconds()) || unix > time.Now().UTC().Unix()+30 {
		_ = os.Remove(stopAuthPath(dir))
		_ = clientFrom(dir, state).ReportTamper("")
		return false
	}
	_ = os.Remove(stopAuthPath(dir))
	return true
}

func writeStopAuth(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(stopAuthPath(dir), []byte(strconv.FormatInt(time.Now().UTC().Unix(), 10)), 0o600)
}

func stopAuthPath(dir string) string {
	return filepath.Join(dir, "stop.ok")
}

type errString string

func (e errString) Error() string { return string(e) }
