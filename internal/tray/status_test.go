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
	if view.LastSyncLabel != FormatSyncTime("2026-12-25T17:04:05Z") || strings.Contains(view.Detail, "unknown") || strings.Contains(view.LastSyncLabel, "UTC") {
		t.Fatalf("%#v", view)
	}
	if !strings.Contains(view.Tooltip, "2612.13") || !strings.Contains(view.Detail, "2612.13") {
		t.Fatalf("tray status must show the product version: %#v", view)
	}
}

func TestHeroStatusShowsBlockThenProtected(t *testing.T) {
	blocked := HeroStatus(FromResponse(ipc.Response{OK: true, Hostname: "lab", EndpointID: "ep_1", PolicyName: "Office", Events: []ipc.TrayEvent{{Name: "Verbatim Store 'n' Go", Decision: "block", Action: "Blocked", Reason: "Unapproved storage"}}}, nil, ""))
	if blocked.Headline != "USB device blocked" || !strings.Contains(blocked.Detail, "Verbatim Store 'n' Go") || blocked.Tone != "red" {
		t.Fatalf("%#v", blocked)
	}
	transfer := HeroStatus(FromResponse(ipc.Response{OK: true, Hostname: "lab", EndpointID: "ep_1", Events: []ipc.TrayEvent{{Name: "Verbatim Store 'n' Go", Decision: "block", Action: "Blocked", Reason: `{"detector":"magic-byte","rule":"extension-spoof"}`}}}, nil, ""))
	if transfer.Headline != "File transfer blocked" || !strings.Contains(transfer.Detail, "File type does not match") {
		t.Fatalf("%#v", transfer)
	}
	cleared := HeroStatus(FromResponse(ipc.Response{OK: true, Hostname: "lab", EndpointID: "ep_1", PolicyName: "Office", Events: []ipc.TrayEvent{{Name: "Keyboard", Decision: "allow", Action: "Allowed"}, {Name: "Verbatim Store 'n' Go", Decision: "block", Action: "Blocked"}}}, nil, ""))
	if cleared.Headline != "This device is protected" {
		t.Fatalf("an older block must not keep the hero red: %#v", cleared)
	}
	ok := HeroStatus(FromResponse(ipc.Response{OK: true, Hostname: "lab", EndpointID: "ep_1", PolicyName: "Office"}, nil, ""))
	if ok.Headline != "This device is protected" || ok.Tone != "green" {
		t.Fatalf("%#v", ok)
	}
}

func TestSearchEventsMatchesFriendlyName(t *testing.T) {
	events := []ipc.TrayEvent{{Name: "Verbatim Store 'n' Go", VendorID: "18a5", ProductID: "0243"}, {Name: "Keyboard"}}
	got := SearchEvents(events, "verbatim")
	if len(got) != 1 || got[0].VendorID != "18a5" {
		t.Fatalf("%#v", got)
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
