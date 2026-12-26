package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/usbids"
)

const (
	activityLimit = 80
	requestLimit  = 20
)

type activityFile struct {
	Events   []ipc.TrayEvent   `json:"events"`
	Requests []ipc.TrayRequest `json:"requests"`
	Seen     map[string]string `json:"seen,omitempty"`
}

func activityPath(dir string) string {
	return filepath.Join(dir, "activity.json")
}

func loadActivity(dir string) activityFile {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return loadActivityUnlocked(dir)
}

func loadActivityUnlocked(dir string) activityFile {
	raw, err := os.ReadFile(activityPath(dir))
	if err != nil {
		return activityFile{Seen: map[string]string{}}
	}
	var file activityFile
	if json.Unmarshal(raw, &file) != nil {
		return activityFile{Seen: map[string]string{}}
	}
	if file.Seen == nil {
		file.Seen = map[string]string{}
	}
	return file
}

func saveActivity(dir string, file activityFile) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	return saveActivityUnlocked(dir, file)
}

func saveActivityUnlocked(dir string, file activityFile) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(activityPath(dir), raw, 0o600)
}

// RecordScan keeps a short local history of USB decisions for the tray companion.
// Repeated identical decisions for the same device are collapsed so the five-second
// agent loop does not flood the log.
func RecordScan(dir string, events []platform.Event, policyID, policyName string, dryRun bool, now time.Time) {
	stateMu.Lock()
	defer stateMu.Unlock()
	file := loadActivityUnlocked(dir)
	stamp := now.UTC().Format(time.RFC3339)
	changed := false
	live := map[string]bool{}
	for _, event := range events {
		key := deviceKey(event.Device)
		live[key] = true
		action := actionLabel(event, dryRun)
		fingerprint := action + "|" + event.RuleID + "|" + event.Detail + "|" + policyID
		if file.Seen[key] == fingerprint {
			continue
		}
		file.Seen[key] = fingerprint
		file.Events = append([]ipc.TrayEvent{{
			ObservedAt: stamp,
			Name:       usbids.FriendlyName(event.Device.VendorID, event.Device.ProductID, event.Device.Name),
			VendorID:   event.Device.VendorID,
			ProductID:  event.Device.ProductID,
			Serial:     event.Device.Serial,
			Class:      event.Device.Class,
			Action:     action,
			Decision:   event.Decision,
			PolicyID:   policyID,
			PolicyName: policyName,
			RuleID:     event.RuleID,
			Reason:     event.Detail,
		}}, file.Events...)
		changed = true
	}
	for key := range file.Seen {
		if !live[key] {
			delete(file.Seen, key)
			changed = true
		}
	}
	if len(file.Events) > activityLimit {
		file.Events = file.Events[:activityLimit]
		changed = true
	}
	if changed {
		_ = saveActivityUnlocked(dir, file)
	}
}

func RecordRequest(dir string, req ipc.TrayRequest) ipc.TrayRequest {
	stateMu.Lock()
	defer stateMu.Unlock()
	file := loadActivityUnlocked(dir)
	if req.ID == "" {
		req.ID = "req_" + time.Now().UTC().Format("20060102150405")
	}
	if req.SubmittedAt == "" {
		req.SubmittedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if req.Status == "" {
		req.Status = "pending"
	}
	if req.Access == "" {
		req.Access = "write"
	}
	file.Requests = append([]ipc.TrayRequest{req}, file.Requests...)
	if len(file.Requests) > requestLimit {
		file.Requests = file.Requests[:requestLimit]
	}
	_ = saveActivityUnlocked(dir, file)
	return req
}

func RecentEvents(dir string) []ipc.TrayEvent {
	return loadActivity(dir).Events
}

func RecentRequests(dir string) []ipc.TrayRequest {
	return loadActivity(dir).Requests
}

func ApplyAccessRequests(dir string, rows []client.AccessRequestStatus) {
	if len(rows) == 0 {
		return
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	file := loadActivityUnlocked(dir)
	byID := map[string]client.AccessRequestStatus{}
	for _, row := range rows {
		if row.ID != "" {
			byID[row.ID] = row
		}
	}
	changed := false
	for i, req := range file.Requests {
		row, ok := byID[req.ID]
		if !ok {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(row.Status))
		comment := strings.TrimSpace(row.DecisionComment)
		if req.Status != status || req.Comment != comment {
			file.Requests[i].Status = status
			file.Requests[i].Comment = comment
			changed = true
		}
		if row.Name != "" && usbids.IsGenericName(req.Name) {
			file.Requests[i].Name = usbids.FriendlyName(row.VendorID, row.ProductID, row.Name)
			changed = true
		}
	}
	if changed {
		_ = saveActivityUnlocked(dir, file)
	}
}

func MarkQueuedRequestSubmitted(dir, queuedID, grantID string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	file := loadActivityUnlocked(dir)
	changed := false
	for i, req := range file.Requests {
		if req.ID == queuedID {
			if grantID != "" {
				file.Requests[i].ID = grantID
			}
			file.Requests[i].Comment = ""
			file.Requests[i].Status = "pending"
			changed = true
		}
	}
	if changed {
		_ = saveActivityUnlocked(dir, file)
	}
}

func MarkRequestEnded(dir, grantID string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	file := loadActivityUnlocked(dir)
	changed := false
	for i, req := range file.Requests {
		if req.ID == grantID && req.Status != "expired" {
			file.Requests[i].Status = "expired"
			changed = true
		}
	}
	if changed {
		_ = saveActivityUnlocked(dir, file)
	}
}

func actionLabel(event platform.Event, dryRun bool) string {
	if dryRun && (event.Decision == string(policy.Block) || event.Type == "device.blocked") {
		return "Audited (Dry-Run)"
	}
	if event.ReadOnly {
		return "Read-Only"
	}
	switch event.Decision {
	case string(policy.Block):
		return "Blocked"
	case string(policy.Audit):
		return "Audited (Dry-Run)"
	default:
		return "Allowed"
	}
}

func deviceKey(device policy.Device) string {
	return strings.ToLower(strings.TrimSpace(device.VendorID) + ":" + strings.TrimSpace(device.ProductID) + ":" + strings.TrimSpace(device.Serial) + ":" + strings.TrimSpace(device.Class) + ":" + strings.TrimSpace(device.Name))
}

func DefaultPosture(doc policy.Document) string {
	access := strings.ToLower(strings.TrimSpace(doc.Storage.DefaultAccess))
	if access == "" {
		switch strings.ToLower(strings.TrimSpace(doc.USB.DefaultAction)) {
		case "allow":
			access = "write"
		case "audit":
			access = "audit"
		default:
			access = "block"
		}
	}
	if doc.Removable.ReadOnly && access == "write" {
		access = "read"
	}
	switch access {
	case "write":
		return "Allow"
	case "read":
		return "Read-Only"
	case "audit":
		return "Dry-Run"
	default:
		return "Block"
	}
}

func RuleSummary(doc policy.Document, policyName string) string {
	parts := []string{}
	if name := strings.TrimSpace(policyName); name != "" {
		parts = append(parts, name)
	}
	parts = append(parts, plural(len(doc.USB.Rules), "USB rule", "USB rules"))
	parts = append(parts, plural(len(doc.Storage.Groups), "storage group", "storage groups"))
	parts = append(parts, plural(len(doc.Exceptions), "exception", "exceptions"))
	if doc.Removable.ReadOnly {
		parts = append(parts, "removable media read-only")
	}
	if doc.Removable.RequireEncryption {
		parts = append(parts, "encryption required")
	}
	return strings.Join(parts, " · ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func publicGrants(state State, now time.Time) []ipc.TrayGrant {
	var out []ipc.TrayGrant
	appendGrant := func(grant policy.Grant, source string) {
		if grant.ExpiresAt != "" {
			exp, err := time.Parse(time.RFC3339Nano, grant.ExpiresAt)
			if err != nil {
				exp, err = time.Parse(time.RFC3339, grant.ExpiresAt)
			}
			if err != nil || !exp.After(now) {
				return
			}
		}
		out = append(out, ipc.TrayGrant{
			ID: grant.ID, VendorID: grant.VendorID, ProductID: grant.ProductID, Serial: grant.Serial,
			Class: grant.Class, ExpiresAt: grant.ExpiresAt, Access: grant.Access, Source: source,
		})
	}
	for _, grant := range state.Grants {
		appendGrant(grant, "console")
	}
	for _, grant := range KeepLocalGrants(state, now) {
		appendGrant(grant, "offline unlock")
	}
	return out
}

func syncStatusFor(state State, cachedAt string, now time.Time) (status, lastSync string) {
	lastSync = strings.TrimSpace(state.LastSyncAt)
	if lastSync == "" {
		lastSync = strings.TrimSpace(cachedAt)
	}
	if lastSync == "" {
		if state.AppliedPolicyVersion > 0 || state.AppliedPolicyHash != "" {
			return "Enrolled, no recent sync time", ""
		}
		return "Never synced", ""
	}
	when, err := time.Parse(time.RFC3339, lastSync)
	if err != nil {
		return "Synced", lastSync
	}
	if now.Sub(when) > 2*time.Minute {
		return "Offline — Using Cached Policy", lastSync
	}
	return "Synced", lastSync
}
