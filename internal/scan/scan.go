package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Detection struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Path   string `json:"path"`
}

type Result struct {
	Result            string      `json:"result"`
	Engine            string      `json:"engine"`
	EngineVersion     string      `json:"engineVersion"`
	SignatureVersion  string      `json:"signatureVersion"`
	SignatureAgeHours int         `json:"signatureAgeHours"`
	FilesScanned      int         `json:"filesScanned"`
	DurationMs        int64       `json:"durationMs"`
	Detections        []Detection `json:"detections"`
}

type Probe struct {
	Name             string
	Version          string
	SignatureVersion string
	ExitCode         int
	Stdout           string
	SignatureAge     time.Duration
	SignatureKnown   bool
	OperationalOK    bool
	Passive          bool
	Disabled         bool
	ThirdParty       bool
	TimedOut         bool
	Missing          bool
	FilesScanned     int
	Detections       []Detection
}

// Decide fails closed. A clean result needs a running engine, fresh signatures, and no detection.
func Decide(primary Probe, fallback *Probe, yara *Probe, maxAge time.Duration) Result {
	engine := usable(primary)
	if engine == nil && fallback != nil {
		engine = usable(*fallback)
	}
	if engine == nil {
		name := primary.Name
		if name == "" {
			name = "none"
		}
		return Result{Result: "failed", Engine: name, Detections: []Detection{}}
	}
	result := verdict(*engine, maxAge)
	if yara != nil {
		extra := verdict(*yara, maxAge)
		result = merge(result, extra)
	}
	if result.Detections == nil {
		result.Detections = []Detection{}
	}
	return result
}

func usable(probe Probe) *Probe {
	if probe.Missing || probe.Disabled || probe.Passive || probe.ThirdParty || probe.Name == "" {
		return nil
	}
	return &probe
}

func verdict(probe Probe, maxAge time.Duration) Result {
	out := Result{
		Engine: probe.Name, EngineVersion: probe.Version, SignatureVersion: probe.SignatureVersion,
		FilesScanned: probe.FilesScanned, Detections: probe.Detections,
	}
	if probe.SignatureKnown && maxAge > 0 {
		out.SignatureAgeHours = int(probe.SignatureAge.Hours())
	} else {
		out.SignatureAgeHours = -1
	}
	switch {
	case probe.TimedOut:
		out.Result = "incomplete"
	case !probe.SignatureKnown || (maxAge > 0 && probe.SignatureAge > maxAge):
		out.Result = "failed"
	case len(probe.Detections) > 0 || infectedExit(probe):
		out.Result = "infected"
	case probe.Name == "defender" && (!probe.OperationalOK || probe.ExitCode != 0):
		out.Result = "failed"
	case probe.Name == "yara" && probe.ExitCode != 0:
		out.Result = "failed"
	case probe.Name != "defender" && probe.Name != "yara" && probe.ExitCode != 0:
		out.Result = "failed"
	default:
		out.Result = "clean"
	}
	return out
}

func infectedExit(probe Probe) bool {
	if probe.Name == "clamav" && probe.ExitCode == 1 {
		return true
	}
	return false
}

func merge(left, right Result) Result {
	out := left
	if right.Result == "infected" || left.Result == "infected" {
		out.Result = "infected"
	} else if right.Result == "failed" || left.Result == "failed" {
		out.Result = "failed"
	} else if right.Result == "incomplete" || left.Result == "incomplete" {
		out.Result = "incomplete"
	}
	out.FilesScanned += right.FilesScanned
	out.Detections = append(append([]Detection{}, left.Detections...), right.Detections...)
	if right.Engine != "" {
		out.Engine = strings.Trim(left.Engine+","+right.Engine, ",")
	}
	return out
}

func (r Result) JSON() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func DefenderArgs(path string) []string {
	escaped := strings.ReplaceAll(path, "'", "''")
	return []string{"-NoProfile", "-NonInteractive", "-Command", "Start-MpScan -ScanType CustomScan -ScanPath '" + escaped + "'"}
}

func ClamArgs(path string) []string {
	return []string{"--fdpass", "--no-summary", path}
}

func ClamScanArgs(path string) []string {
	return []string{"--no-summary", path}
}

func YaraArgs(rules, path string) []string {
	return []string{"-r", rules, path}
}

func FreshclamArgs() []string {
	return []string{"--quiet"}
}

func ParseClamAV(stdout string) (int, []Detection) {
	files := 0
	var found []Detection
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Scanned files:") {
			files, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Scanned files:")))
		}
		if strings.HasSuffix(line, " FOUND") {
			parts := strings.SplitN(strings.TrimSuffix(line, " FOUND"), ": ", 2)
			if len(parts) == 2 {
				found = append(found, Detection{Path: parts[0], Name: parts[1]})
			}
		}
	}
	return files, found
}

func ParseDefenderStatus(text string) (passive, disabled, thirdParty bool, updated time.Time, version string, ok bool) {
	lower := strings.ToLower(text)
	if strings.TrimSpace(text) == "" {
		return false, false, false, time.Time{}, "", false
	}
	ok = true
	if strings.Contains(lower, "amrunningmode") && strings.Contains(lower, "passive") {
		passive = true
	}
	if strings.Contains(lower, "antivirussignatureage") && strings.Contains(lower, "disabled") {
		disabled = true
	}
	if strings.Contains(lower, "real time protection") && strings.Contains(lower, "disabled") {
		disabled = true
	}
	if strings.Contains(lower, "thirdparty") || strings.Contains(lower, "productstate") {
		thirdParty = strings.Contains(lower, "third")
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(strings.ToLower(line), "antivirussignaturelastupdated") || strings.Contains(strings.ToLower(line), "antivirussignatureversion") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && strings.Contains(strings.ToLower(parts[0]), "version") {
				version = strings.TrimSpace(parts[1])
			}
			if len(parts) == 2 && strings.Contains(strings.ToLower(parts[0]), "lastupdated") {
				updated, _ = time.Parse("1/2/2006 3:04:05 PM", strings.TrimSpace(parts[1]))
				if updated.IsZero() {
					updated, _ = time.Parse(time.RFC3339, strings.TrimSpace(parts[1]))
				}
			}
		}
	}
	return passive, disabled, thirdParty, updated, version, ok
}

func ParseYARA(stdout string) []Detection {
	var found []Detection
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			found = append(found, Detection{Name: fields[0], Path: fields[len(fields)-1]})
		}
	}
	return found
}

func HashDetections(root string, found []Detection) []Detection {
	out := make([]Detection, 0, len(found))
	for _, item := range found {
		next := item
		if path := filepath.Clean(item.Path); path != "" && (root == "" || strings.HasPrefix(path, filepath.Clean(root))) {
			if raw, err := os.ReadFile(path); err == nil && len(raw) <= 32<<20 {
				sum := sha256.Sum256(raw)
				next.SHA256 = hex.EncodeToString(sum[:])
				if root != "" {
					if rel, err := filepath.Rel(root, path); err == nil {
						next.Path = rel
					}
				}
			}
		}
		out = append(out, next)
	}
	return out
}

func SignatureAge(paths []string, now time.Time) (time.Duration, bool) {
	var newest time.Time
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() {
		return 0, false
	}
	return now.Sub(newest), true
}
