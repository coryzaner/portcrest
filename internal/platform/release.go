package platform

import (
	"encoding/json"
	"os"
	"time"

	"usbcontrol.dev/agent/internal/dlp"
	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/scan"
)

// AuditSink receives scan and DLP events produced while a drive is held. The agent uploads them.
var AuditSink func(Event)

var statContent = os.Stat
var inspectContent = func(path string, rules []dlp.Rule, magicBytes, authenticode string, maxBytes int) ([]dlp.Finding, error) {
	return dlp.InspectConfiguredLimit(path, rules, magicBytes, authenticode, maxBytes)
}

func storageReleased(doc policy.Document, device Observed, users []policy.AccessUser, scanner Scanner, mode string, maxAge time.Duration, runner Runner, now time.Time) bool {
	if mode != "skip" {
		if doc.Scan.ForceBeforeMount {
			if !forcedScan(doc, device, users, scanner, maxAge, runner, now) {
				return false
			}
		} else if !scansClean(device, scanner, mode, maxAge, runner) {
			return false
		}
	}
	if !doc.DLP.Enabled {
		return true
	}
	return dlpAllows(doc, device, users)
}

func forcedScan(doc policy.Document, device Observed, users []policy.AccessUser, scanner Scanner, maxAge time.Duration, runner Runner, now time.Time) bool {
	subject := subjectFrom(device, users)
	if rel := scan.DecideRelease(scan.Result{}, doc.ScanExceptions, subject, now); rel.Outcome == "exempt" {
		finishScan(device, rel, scan.Result{Engine: "clamav"})
		return true
	}
	scan.Emit(scan.WaitingStatus())
	if scanner == nil {
		rel := scan.Release{Outcome: "failed", Summary: "The scan failed or the signatures are too old."}
		finishScan(device, rel, scan.Result{Engine: "none"})
		return false
	}
	seen := map[string]bool{}
	var last scan.Result
	var lastRel scan.Release
	for round := 0; round < 4; round++ {
		if !holdForScan(device, runner) {
			rel := scan.Release{Outcome: "failed", Summary: "The drive could not be held for scanning."}
			finishScan(device, rel, last)
			return false
		}
		targets := scanTargets(device)
		if len(targets) == 0 {
			rel := scan.Release{Outcome: "incomplete", Summary: "The scan timed out or did not finish."}
			finishScan(device, rel, last)
			return false
		}
		added := false
		for _, path := range targets {
			if seen[path] {
				continue
			}
			added = true
			parsed := parseScan(scanner.Scan(path, "open-source", maxAge))
			rel := scan.DecideRelease(parsed, doc.ScanExceptions, subject, now)
			last, lastRel = parsed, rel
			if !rel.Mount {
				finishScan(device, rel, parsed)
				return false
			}
			seen[path] = true
		}
		if !added || covers(seen, scanTargets(device)) {
			if lastRel.Outcome == "" {
				lastRel = scan.Release{Mount: true, Outcome: "clean", Summary: "Scan finished clean."}
			}
			finishScan(device, lastRel, last)
			return true
		}
	}
	rel := scan.Release{Outcome: "incomplete", Summary: "The scan timed out or did not finish."}
	finishScan(device, rel, last)
	return false
}

func finishScan(device Observed, rel scan.Release, result scan.Result) {
	scan.Emit(scan.StatusFrom(rel, result))
	if AuditSink == nil || rel.Outcome == "" {
		return
	}
	decision := "block"
	if rel.Mount {
		decision = "allow"
	}
	AuditSink(Event{
		Type: "scan." + rel.Outcome, Decision: decision, Detail: scan.EventDetail(rel, result),
		Device: policy.Device{VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class, Name: device.Name, Encrypted: device.Encrypted},
	})
}

func parseScan(result ScanResult) scan.Result {
	var parsed scan.Result
	if json.Unmarshal([]byte(result.Detail), &parsed) == nil && parsed.Result != "" {
		if parsed.Detections == nil {
			parsed.Detections = []scan.Detection{}
		}
		return parsed
	}
	return scan.Result{Result: result.Result, Detections: []scan.Detection{}}
}

func subjectFrom(device Observed, users []policy.AccessUser) scan.Subject {
	subject := scan.Subject{Serial: device.Serial}
	for _, user := range users {
		if user.Locked || user.Unresolved {
			continue
		}
		if user.UPN != "" {
			subject.UPNs = append(subject.UPNs, user.UPN)
		}
		subject.GroupIDs = append(subject.GroupIDs, user.GroupIDs...)
	}
	return subject
}

func dlpAllows(doc policy.Document, device Observed, users []policy.AccessUser) bool {
	var rules []dlp.Rule
	for _, rule := range doc.DLP.Rules {
		rules = append(rules, dlp.Rule{ID: rule.ID, Kind: rule.Kind, Enabled: rule.Enabled, Action: rule.Action, LabelName: rule.LabelName, LabelGUID: rule.LabelGUID, Name: rule.Name})
	}
	if action := encryptedContainerAction(doc.DLP.EncryptedContainers); action != "" {
		rules = append(rules, dlp.Rule{ID: "dlp_encrypted", Kind: "encrypted-container", Enabled: true, Action: action, Name: "Encrypted container"})
	}
	user := ""
	for _, item := range users {
		if item.UPN != "" && !item.Locked {
			user = item.UPN
			break
		}
	}
	paths := contentPaths(device)
	if len(paths) == 0 {
		return false
	}
	blocked := false
	for _, path := range paths {
		findings, err := inspectContent(path, rules, doc.Inspect.MagicBytes, doc.Inspect.Authenticode, doc.DLP.MaxFileBytes)
		if err != nil {
			return false
		}
		for _, finding := range findings {
			finding.User = user
			if AuditSink != nil {
				AuditSink(Event{
					Type: "dlp." + finding.Action, Decision: finding.Action, Detail: finding.JSON(),
					Device: policy.Device{VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class, Name: device.Name},
				})
			}
			if finding.Action == "block" {
				blocked = true
			}
		}
	}
	return !blocked
}

func encryptedContainerAction(value string) string {
	switch value {
	case "block":
		return "block"
	case "off":
		return ""
	default:
		return "audit"
	}
}

func contentPaths(device Observed) []string {
	var out []string
	seen := map[string]bool{}
	for _, path := range append([]string{device.Mount}, device.Mounts...) {
		if path == "" || seen[path] || !safeMount(path) {
			continue
		}
		info, err := statContent(path)
		if err != nil || !info.IsDir() {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	return out
}
