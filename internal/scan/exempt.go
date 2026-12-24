package scan

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

type Subject struct {
	Serial   string
	UPNs     []string
	GroupIDs []string
}

type Release struct {
	Mount       bool
	Outcome     string
	ExceptionID string
	Threat      string
	Summary     string
}

// DecideRelease fails closed unless the scan is clean or an active exception covers the device or every detection.
// A device, user, or group exception skips the scan result. A hash or path exception covers individual files.
func DecideRelease(result Result, exceptions []policy.ScanException, subject Subject, now time.Time) Release {
	if ex, ok := matchScope(exceptions, subject, now); ok {
		return Release{
			Mount: true, Outcome: "exempt", ExceptionID: ex.ID, Summary: exemptSummary(ex),
		}
	}
	filtered, applied := coverDetections(result.Detections, exceptions, now)
	result.Detections = filtered
	switch result.Result {
	case "clean":
		if !openSourceEngine(result.Engine) {
			return Release{Mount: false, Outcome: "failed", Summary: "The scan did not use the open-source engine."}
		}
		return Release{Mount: true, Outcome: "clean", Summary: "Scan finished clean."}
	case "infected":
		if len(filtered) == 0 && applied != "" {
			return Release{Mount: true, Outcome: "exempt", ExceptionID: applied, Summary: "Every detection matched an audited file exception."}
		}
		threat := ""
		if len(filtered) > 0 {
			threat = filtered[0].Name
		}
		return Release{Mount: false, Outcome: "infected", Threat: threat, Summary: "Threat " + threat}
	case "incomplete":
		return Release{Mount: false, Outcome: "incomplete", Summary: "The scan timed out or did not finish."}
	default:
		return Release{Mount: false, Outcome: "failed", Summary: "The scan failed or the signatures are too old."}
	}
}

func openSourceEngine(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, "none") {
		return false
	}
	seen := false
	for _, part := range strings.Split(name, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.EqualFold(part, "none") || (part != "clamav" && part != "yara") {
			return false
		}
		seen = true
	}
	return seen
}

func matchScope(exceptions []policy.ScanException, subject Subject, now time.Time) (policy.ScanException, bool) {
	for _, item := range exceptions {
		if !active(item, now) {
			continue
		}
		switch item.Kind {
		case "serial":
			if item.Serial != "" && strings.EqualFold(item.Serial, subject.Serial) {
				return item, true
			}
		case "user":
			for _, upn := range subject.UPNs {
				if item.UPN != "" && strings.EqualFold(item.UPN, upn) {
					return item, true
				}
			}
		case "group":
			for _, id := range subject.GroupIDs {
				if item.GroupID != "" && item.GroupID == id {
					return item, true
				}
			}
		}
	}
	return policy.ScanException{}, false
}

func coverDetections(found []Detection, exceptions []policy.ScanException, now time.Time) ([]Detection, string) {
	var kept []Detection
	applied := ""
	for _, item := range found {
		if ex, ok := matchFile(exceptions, item, now); ok {
			applied = ex.ID
			continue
		}
		kept = append(kept, item)
	}
	return kept, applied
}

func matchFile(exceptions []policy.ScanException, found Detection, now time.Time) (policy.ScanException, bool) {
	sum := strings.ToLower(strings.TrimSpace(found.SHA256))
	path := found.Path
	for _, item := range exceptions {
		if !active(item, now) {
			continue
		}
		switch item.Kind {
		case "sha256":
			if len(sum) == 64 && strings.EqualFold(item.SHA256, sum) {
				return item, true
			}
		case "path":
			if pathMatch(item.PathPattern, path) {
				return item, true
			}
		}
	}
	return policy.ScanException{}, false
}

func active(item policy.ScanException, now time.Time) bool {
	if strings.TrimSpace(item.ExpiresAt) == "" {
		return true
	}
	expiry, err := time.Parse(time.RFC3339, item.ExpiresAt)
	if err != nil {
		return false
	}
	return expiry.After(now)
}

func pathMatch(pattern, full string) bool {
	pattern = strings.ToLower(filepath.ToSlash(strings.TrimSpace(pattern)))
	full = strings.ToLower(filepath.ToSlash(strings.TrimSpace(full)))
	if pattern == "" || full == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(full))
	if ok, _ := filepath.Match(pattern, base); ok {
		return true
	}
	if ok, _ := filepath.Match(pattern, full); ok {
		return true
	}
	if strings.HasPrefix(pattern, "**/") {
		suffix := strings.TrimPrefix(pattern, "**/")
		if ok, _ := filepath.Match(suffix, base); ok {
			return true
		}
	}
	if strings.HasPrefix(pattern, "*") && strings.HasSuffix(pattern, "*") && len(pattern) > 2 {
		needle := strings.Trim(pattern, "*")
		return needle != "" && (strings.Contains(full, needle) || strings.Contains(base, needle))
	}
	return false
}

func exemptSummary(item policy.ScanException) string {
	return "Scan exception " + item.ID + " applied for " + item.Owner + ": " + item.Reason
}

// EventDetail is the audit payload. It records engine metadata and hashes, not file contents.
func EventDetail(rel Release, result Result) string {
	detections := result.Detections
	if detections == nil {
		detections = []Detection{}
	}
	if len(detections) > 20 {
		detections = detections[:20]
	}
	body := map[string]any{
		"engine": result.Engine, "engineVersion": result.EngineVersion,
		"signatureVersion": result.SignatureVersion, "signatureAgeHours": result.SignatureAgeHours,
		"durationMs": result.DurationMs, "filesScanned": result.FilesScanned,
		"detections": detections, "exceptionId": rel.ExceptionID,
		"outcome": rel.Outcome, "summary": rel.Summary, "threat": rel.Threat,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "{}"
	}
	return string(raw)
}
