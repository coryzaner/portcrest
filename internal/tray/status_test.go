package tray

import (
	"errors"
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestDisconnectedWhenIPCFails(t *testing.T) {
	view := FromResponse(ipc.Response{}, errors.New("down"), "https://console.example")
	if view.Connected || view.Mode != "Connecting..." || view.Console != "https://console.example" {
		t.Fatalf("%#v", view)
	}
}

func TestDryRunStatus(t *testing.T) {
	view := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: true, PolicyVersion: 3, PolicyName: "Office", SyncStatus: "Synced", LastSyncAt: "2026-12-25T17:04:05Z", DefaultPosture: "Block"}, nil, "")
	if !view.Connected || !view.DryRun || view.Mode != "Dry-Run" {
		t.Fatalf("%#v", view)
	}
	if !strings.Contains(view.Tooltip, "Dry-Run") || !strings.Contains(view.Detail, "lab-win11") {
		t.Fatalf("%#v", view)
	}
	if view.LastSyncLabel != "2026-12-25 17:04 UTC" || strings.Contains(view.Detail, "unknown") {
		t.Fatalf("%#v", view)
	}
	if !strings.Contains(view.Tooltip, "2612.2") || !strings.Contains(view.Detail, "2612.2") {
		t.Fatalf("tray status must show the product version: %#v", view)
	}
}

func TestEnforcingStatus(t *testing.T) {
	view := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: false}, nil, "")
	if view.Mode != "Enforcing" || view.DryRun {
		t.Fatalf("%#v", view)
	}
}

func TestMissingSyncIsNeverRatherThanUnknown(t *testing.T) {
	view := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1"}, nil, "")
	if view.SyncStatus != "Never synced" || view.LastSyncLabel != "Never" {
		t.Fatalf("%#v", view)
	}
	if strings.Contains(view.Detail, "Sync: unknown") {
		t.Fatalf("%s", view.Detail)
	}
}

func TestFilterAndEventLine(t *testing.T) {
	events := []ipc.TrayEvent{
		{ObservedAt: "2026-12-25T17:00:00Z", Name: "Stick", VendorID: "abcd", ProductID: "1234", Action: "Blocked", PolicyName: "Office", RuleID: "r1"},
		{ObservedAt: "2026-12-25T17:01:00Z", Name: "Mouse", VendorID: "1111", ProductID: "2222", Action: "Allowed"},
		{ObservedAt: "2026-12-25T17:02:00Z", Name: "Drive", VendorID: "3333", ProductID: "4444", Action: "Audited (Dry-Run)", PolicyName: "Office", Reason: "default"},
	}
	if len(FilterEvents(events, "blocked")) != 2 {
		t.Fatalf("%#v", FilterEvents(events, "blocked"))
	}
	if len(FilterEvents(events, "allowed")) != 1 {
		t.Fatalf("%#v", FilterEvents(events, "allowed"))
	}
	line := EventLine(events[0])
	if !strings.Contains(line, "Stick") || !strings.Contains(line, "abcd:1234") || !strings.Contains(line, "Office / r1") {
		t.Fatal(line)
	}
}
