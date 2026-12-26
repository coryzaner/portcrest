package tray

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/ipc"
)

type View struct {
	Connected      bool
	Enrolled       bool
	DryRun         bool
	Hostname       string
	Endpoint       string
	Mode           string
	Tooltip        string
	Detail         string
	Console        string
	Scan           string
	PolicyName     string
	PolicyID       string
	PolicyVersion  int
	DefaultPosture string
	RuleSummary    string
	SyncStatus     string
	LastSyncAt     string
	LastSyncLabel  string
	Enrollment     string
	Events         []ipc.TrayEvent
	Grants         []ipc.TrayGrant
	Requests       []ipc.TrayRequest
	UpdateStatus   string
	RebootRequired bool
	RebootDetail   string
	Reconnecting   bool
	QueueEvents    int
	QueueRequests  int
	LastSyncError  string
}

func FromResponse(resp ipc.Response, err error, console string) View {
	if err != nil {
		return OfflineView(console, true)
	}
	host := strings.TrimSpace(resp.Hostname)
	if host == "" {
		host = "this computer"
	}
	mode := "Enforcing"
	if resp.DryRun {
		mode = "Dry-Run"
	}
	scan := strings.TrimSpace(resp.ScanMessage)
	policyName := strings.TrimSpace(resp.PolicyName)
	if policyName == "" {
		policyName = strings.TrimSpace(resp.PolicyID)
	}
	if policyName == "" {
		policyName = "No policy applied yet"
	}
	syncStatus := strings.TrimSpace(resp.SyncStatus)
	if syncStatus == "" {
		syncStatus = "Never synced"
	}
	lastSync := strings.TrimSpace(resp.LastSyncAt)
	if lastSync == "" {
		lastSync = strings.TrimSpace(resp.CachedAt)
	}
	enrollment := "Not enrolled"
	if resp.EndpointID != "" {
		enrollment = "Enrolled"
	}
	posture := strings.TrimSpace(resp.DefaultPosture)
	if posture == "" {
		posture = "Not reported"
	}
	productVersion := brand.Load().Version
	tooltip := fmt.Sprintf("PortCrest %s · %s · %s", productVersion, mode, host)
	detail := fmt.Sprintf("PortCrest %s\nHost: %s\nEndpoint: %s\nMode: %s\nPolicy: %s\nPolicy version: %d\nDefault USB posture: %s\nSync: %s\nLast sync: %s",
		productVersion, host, empty(resp.EndpointID, "not enrolled"), mode, policyName, resp.PolicyVersion, posture, syncStatus, FormatSyncTime(lastSync))
	if summary := strings.TrimSpace(resp.RuleSummary); summary != "" {
		detail += "\nRules: " + summary
	}
	if scan != "" {
		detail += "\nScan: " + scan
	}
	if resp.Detail != "" {
		detail += "\n" + resp.Detail
	}
	updateStatus := strings.TrimSpace(resp.UpdateStatus)
	if updateStatus != "" {
		detail += "\nClient: " + updateStatus
	}
	if console == "" {
		console = strings.TrimSpace(resp.ConsoleURL)
	}
	return View{
		Connected:      true,
		Enrolled:       resp.EndpointID != "",
		DryRun:         resp.DryRun,
		Hostname:       host,
		Endpoint:       resp.EndpointID,
		Mode:           mode,
		Tooltip:        tooltip,
		Detail:         detail,
		Console:        console,
		Scan:           scan,
		PolicyName:     policyName,
		PolicyID:       resp.PolicyID,
		PolicyVersion:  resp.PolicyVersion,
		DefaultPosture: posture,
		RuleSummary:    resp.RuleSummary,
		SyncStatus:     syncStatus,
		LastSyncAt:     lastSync,
		LastSyncLabel:  FormatSyncTime(lastSync),
		Enrollment:     enrollment,
		Events:         resp.Events,
		Grants:         resp.Grants,
		Requests:       resp.Requests,
		UpdateStatus:   updateStatus,
		RebootRequired: resp.RebootRequired,
		RebootDetail:   resp.RebootDetail,
		QueueEvents:    resp.QueueEvents,
		QueueRequests:  resp.QueueRequests,
		LastSyncError:  resp.LastSyncError,
	}
}

type Hero struct {
	Headline string
	Detail   string
	Tone     string
}

func HeroStatus(view View) Hero {
	if !view.Connected {
		return Hero{Headline: "PortCrest is starting", Detail: "Waiting for the endpoint agent service.", Tone: "amber"}
	}
	if event, ok := LatestBlock(view.Events); ok {
		title, detail := BlockNotice(event)
		return Hero{Headline: title, Detail: detail, Tone: "red"}
	}
	return Hero{Headline: "This device is protected", Detail: empty(view.PolicyName, "USB Control is enforcing policy") + " · " + view.Mode, Tone: "green"}
}

func LatestBlock(events []ipc.TrayEvent) (ipc.TrayEvent, bool) {
	if len(events) == 0 {
		return ipc.TrayEvent{}, false
	}
	event := events[0]
	if isBlockEvent(event) {
		return event, true
	}
	return ipc.TrayEvent{}, false
}

func isBlockEvent(event ipc.TrayEvent) bool {
	action := strings.ToLower(strings.TrimSpace(event.Action))
	return event.Decision == "block" || strings.Contains(action, "block")
}

func BlockNotice(event ipc.TrayEvent) (string, string) {
	name := FriendlyEventName(event)
	if name == "" {
		name = "USB device"
	}
	reason := friendlyReason(event.Reason)
	title := "USB device blocked"
	if isTransferBlock(event) {
		title = "File transfer blocked"
	}
	if EncryptionRestricted(event.Reason) {
		title = "USB drive needs encryption"
		return title, name + " · " + reason + " Encrypt this USB drive now (BitLocker To Go) if this computer allows it."
	}
	return title, name + " · " + reason
}

func EncryptionRestricted(reason string) bool {
	text := strings.ToLower(reason)
	return strings.Contains(text, "encryption required")
}

func isTransferBlock(event ipc.TrayEvent) bool {
	reason := strings.TrimSpace(event.Reason)
	return strings.HasPrefix(reason, "{") || strings.Contains(strings.ToLower(event.Class), "volume")
}

func friendlyReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return "Blocked by policy"
	}
	if strings.HasPrefix(reason, "{") {
		var finding struct {
			Detector string `json:"detector"`
			Rule     string `json:"rule"`
			Masked   string `json:"masked"`
		}
		if json.Unmarshal([]byte(reason), &finding) == nil {
			switch finding.Detector {
			case "magic-byte":
				return "File type does not match the extension"
			case "authenticode":
				return "Unsigned or invalid Windows signature"
			case "encrypted-container":
				return "Encrypted container blocked by policy"
			case "purview-label":
				if finding.Masked != "" {
					return "Purview label " + finding.Masked
				}
			}
			if finding.Rule != "" {
				return finding.Rule
			}
			return "Blocked by data protection policy"
		}
	}
	return reason
}

func BlockKey(event ipc.TrayEvent) string {
	return event.ObservedAt + "|" + event.VendorID + "|" + event.ProductID + "|" + event.Serial + "|" + event.Action + "|" + event.Reason
}

func FormatLocalTime(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "—"
	}
	when, err := time.Parse(time.RFC3339, value)
	if err != nil {
		when, err = time.Parse(time.RFC3339Nano, value)
	}
	if err != nil {
		return value
	}
	return when.Local().Format("15:04")
}

func SearchEvents(events []ipc.TrayEvent, query string) []ipc.TrayEvent {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return events
	}
	var out []ipc.TrayEvent
	for _, event := range events {
		blob := strings.ToLower(strings.Join([]string{event.Name, event.VendorID, event.ProductID, event.Serial, event.Class, event.Action, event.PolicyName, event.Reason}, " "))
		if strings.Contains(blob, query) {
			out = append(out, event)
		}
	}
	return out
}

func FormatSyncTime(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "Never"
	}
	when, err := time.Parse(time.RFC3339, value)
	if err != nil {
		when, err = time.Parse(time.RFC3339Nano, value)
	}
	if err != nil {
		return value
	}
	return when.Local().Format("2006-01-02 15:04")
}

// FormatLocalDateTime renders an RFC3339 timestamp in the computer's local timezone.
func FormatLocalDateTime(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "—"
	}
	when, err := time.Parse(time.RFC3339, value)
	if err != nil {
		when, err = time.Parse(time.RFC3339Nano, value)
	}
	if err != nil {
		return value
	}
	return when.Local().Format("2006-01-02 15:04:05")
}

func FilterEvents(events []ipc.TrayEvent, filter string) []ipc.TrayEvent {
	filter = strings.ToLower(strings.TrimSpace(filter))
	if filter == "" || filter == "all" {
		return events
	}
	var out []ipc.TrayEvent
	for _, event := range events {
		action := strings.ToLower(event.Action)
		switch filter {
		case "blocked":
			if strings.Contains(action, "block") || strings.Contains(action, "dry-run") {
				out = append(out, event)
			}
		case "allowed":
			if action == "allowed" || action == "read-only" {
				out = append(out, event)
			}
		}
	}
	return out
}

func EventColumns(event ipc.TrayEvent) (when, name, ids, action, match string) {
	name = FriendlyEventName(event)
	if name == "" {
		name = "USB device"
	}
	ids = strings.TrimSpace(event.VendorID)
	if event.ProductID != "" {
		if ids != "" {
			ids += ":"
		}
		ids += event.ProductID
	}
	if ids == "" {
		ids = "unknown"
	}
	policy := strings.TrimSpace(event.PolicyName)
	if policy == "" {
		policy = strings.TrimSpace(event.PolicyID)
	}
	rule := strings.TrimSpace(event.RuleID)
	if rule == "" {
		rule = strings.TrimSpace(event.Reason)
	}
	match = policy
	if rule != "" {
		if match != "" {
			match += " / "
		}
		match += rule
	}
	if match == "" {
		match = "no matching rule recorded"
	}
	return FormatSyncTime(event.ObservedAt), name, ids, empty(event.Action, "Unknown"), match
}

func EventLine(event ipc.TrayEvent) string {
	when, name, ids, action, match := EventColumns(event)
	return fmt.Sprintf("%-20s  %-22s  %-13s  %-18s  %s", when, clip(name, 22), clip(ids, 13), clip(action, 18), match)
}

func clip(value string, width int) string {
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 1 {
		return string(runes[:width])
	}
	return string(runes[:width-1]) + "…"
}

func empty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
