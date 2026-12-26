package tray

import (
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestToastGateDebouncesTheSameDevice(t *testing.T) {
	gate := NewToastGate(30 * time.Second)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	event := ipc.TrayEvent{VendorID: "0781", ProductID: "5581", Serial: "STICK-1", Action: "Blocked", Decision: "block", ObservedAt: now.Format(time.RFC3339)}
	if !gate.Allow(event, now) {
		t.Fatal("first block should notify")
	}
	flap := event
	flap.ObservedAt = now.Add(2 * time.Second).Format(time.RFC3339)
	if gate.Allow(flap, now.Add(2*time.Second)) {
		t.Fatal("flapping device notified again inside the debounce window")
	}
	if !gate.Allow(flap, now.Add(31*time.Second)) {
		t.Fatal("a later distinct block should notify after the debounce window")
	}
}

func TestToastGateDoesNotRenotifyTheSameBlockEvent(t *testing.T) {
	gate := NewToastGate(45 * time.Second)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	event := ipc.TrayEvent{VendorID: "0781", ProductID: "5581", Serial: "STICK-1", Action: "Blocked", Decision: "block", ObservedAt: now.Format(time.RFC3339), Reason: "default for removable storage"}
	if !gate.Allow(event, now) {
		t.Fatal("first block should notify")
	}
	for _, later := range []time.Duration{5 * time.Second, 45 * time.Second, 90 * time.Second, 10 * time.Minute} {
		if gate.Allow(event, now.Add(later)) {
			t.Fatalf("same block event re-notified after %s", later)
		}
	}
}

func TestToastGateTreatsCompositeInterfacesSeparatelyBySerial(t *testing.T) {
	gate := NewToastGate(30 * time.Second)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	first := ipc.TrayEvent{VendorID: "046d", ProductID: "c52b", Serial: "RX-1", Decision: "block", Action: "Blocked"}
	second := ipc.TrayEvent{VendorID: "046d", ProductID: "c52b", Serial: "RX-2", Decision: "block", Action: "Blocked"}
	if !gate.Allow(first, now) || !gate.Allow(second, now) {
		t.Fatal("distinct devices should each notify once")
	}
	if gate.Allow(first, now.Add(time.Second)) {
		t.Fatal("same composite device notified twice")
	}
}

func TestMenuStatusLines(t *testing.T) {
	posture := MenuPosture(true, "Block")
	if posture != "Posture: Block (Dry-Run)" {
		t.Fatalf("dry-run posture = %q", posture)
	}
	if MenuPosture(false, "Block") != "Posture: Enforce" {
		t.Fatalf("enforce posture = %q", MenuPosture(false, "Block"))
	}
	if got := MenuSync(true, "Synced", time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC), time.Date(2026, 12, 26, 12, 0, 12, 0, time.UTC), 0, 0); got != "Synced · 12s ago" {
		t.Fatalf("sync line = %q", got)
	}
	if got := MenuSync(false, "Offline — Using Cached Policy", time.Time{}, time.Now(), 2, 1); got != "Offline · 3 queued" {
		t.Fatalf("offline line = %q", got)
	}
}
