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
	view := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: true, PolicyVersion: 3, SyncStatus: "Synced"}, nil, "")
	if !view.Connected || !view.DryRun || view.Mode != "Dry-run" {
		t.Fatalf("%#v", view)
	}
	if !strings.Contains(view.Tooltip, "Dry-run") || !strings.Contains(view.Detail, "lab-win11") {
		t.Fatalf("%#v", view)
	}
}

func TestEnforcingStatus(t *testing.T) {
	view := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: false}, nil, "")
	if view.Mode != "Enforcing" || view.DryRun {
		t.Fatalf("%#v", view)
	}
}
