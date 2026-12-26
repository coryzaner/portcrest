package tray

import (
	"fmt"
	"strings"

	"usbcontrol.dev/agent/internal/ipc"
)

// PolicyDetailsText is the Policy Details tab body for a live tray view.
func PolicyDetailsText(view View) string {
	if !view.Connected {
		return empty(view.Detail, "Waiting for the endpoint agent service.")
	}
	if !view.Enrolled {
		return "This computer is not enrolled."
	}
	mode := empty(view.Mode, "Unknown")
	if view.DryRun {
		mode = "Dry-Run"
	} else if mode == "Enforcing" {
		mode = "Enforce"
	}
	lines := []string{
		"Policy: " + empty(view.PolicyName, "No policy applied yet"),
		fmt.Sprintf("Version: %d", view.PolicyVersion),
		"Mode: " + mode,
		"Default USB posture: " + empty(view.DefaultPosture, "Not reported"),
		"Rules: " + empty(view.RuleSummary, "No rule summary yet"),
		"Sync: " + empty(view.SyncStatus, "Never synced"),
		"Last sync: " + empty(view.LastSyncLabel, "Never"),
	}
	if scan := strings.TrimSpace(view.Scan); scan != "" {
		lines = append(lines, "Scan: "+scan)
	}
	if update := strings.TrimSpace(view.UpdateStatus); update != "" {
		lines = append(lines, "Client: "+update)
	}
	return strings.Join(lines, "\n")
}

// RequestRows formats recent access requests for the Access Requests tab.
func RequestRows(requests []ipc.TrayRequest) []string {
	if len(requests) == 0 {
		return []string{"No access requests have been submitted from this computer yet."}
	}
	rows := make([]string, 0, len(requests))
	for _, req := range requests {
		name := empty(req.Name, "USB device")
		status := empty(req.Status, "pending")
		access := AccessLabel(req.Access)
		when := FormatLocalTime(req.SubmittedAt)
		id := strings.TrimSpace(req.ID)
		line := fmt.Sprintf("%s  %s  %s  %dm  %s  %s", when, name, access, req.Minutes, status, empty(req.Reason, "No reason recorded"))
		if id != "" {
			line = id + "  " + line
		}
		rows = append(rows, line)
	}
	return rows
}

// ActivityRows formats the Activity Log tab, including an empty-state row.
func ActivityRows(events []ipc.TrayEvent, filter, query string) [][]string {
	visible := SearchEvents(FilterEvents(events, filter), query)
	if len(visible) == 0 {
		return [][]string{{"—", "No USB activity recorded yet on this computer.", "", "", ""}}
	}
	rows := make([][]string, 0, len(visible))
	for _, event := range visible {
		when, name, ids, action, match := EventColumns(event)
		if event.Serial != "" {
			ids += "  " + event.Serial
		}
		rows = append(rows, []string{FormatLocalTime(event.ObservedAt), name, ids, action, match})
		_ = when
	}
	return rows
}

// UnlockHelp is the Offline Unlock tab introduction.
func UnlockHelp(view View) string {
	if !view.Connected {
		return "The PortCrest agent service is not reachable. Offline unlock will work when the service answers."
	}
	if !view.Enrolled {
		return "This computer is not enrolled, so an offline unlock code cannot be applied yet."
	}
	return "Enter the one-time offline unlock code from your administrator. Select a USB device on Overview first if more than one device is attached."
}

// RequestSubmittedMessage is the Overview status line after a successful request.
func RequestSubmittedMessage(id, submittedAt string) string {
	when := FormatLocalTime(submittedAt)
	if strings.TrimSpace(id) == "" {
		return "Request submitted at " + when
	}
	return "Request " + id + " submitted at " + when
}

// AccessLabel turns stored access tokens into the tray's human-readable labels.
func AccessLabel(access string) string {
	switch strings.ToLower(strings.TrimSpace(access)) {
	case "read", "read-only", "readonly":
		return "Read-Only"
	case "bypass", "device class bypass":
		return "Device Class Bypass"
	case "write", "read_write", "read-write", "read & write", "":
		return "Read & Write"
	default:
		return access
	}
}

// PostureLabel clarifies Dry-Run next to the default USB posture.
func PostureLabel(view View) string {
	posture := empty(view.DefaultPosture, "—")
	if view.DryRun && !strings.Contains(strings.ToLower(posture), "dry-run") {
		return posture + " (Dry-Run)"
	}
	return posture
}
