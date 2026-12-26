package platform

import (
	"path/filepath"
	"testing"

	"usbcontrol.dev/agent/internal/policy"
)

func TestEventsOnChangeSurvivesProcessRestart(t *testing.T) {
	dir := t.TempDir()
	ResetSeenDevices()
	event := Event{Type: "device.blocked", Decision: "block", Device: policy.Device{VendorID: "18A5", ProductID: "0302", Serial: "25121113740766", Class: "storage"}}
	if got := EventsOnChange([]Event{event}); len(got) != 1 {
		t.Fatalf("first sighting = %d", len(got))
	}
	path := filepath.Join(dir, "seen-devices.json")
	if err := SaveSeenDevices(path); err != nil {
		t.Fatal(err)
	}
	ResetSeenDevices()
	if err := LoadSeenDevices(path); err != nil {
		t.Fatal(err)
	}
	if got := EventsOnChange([]Event{event}); len(got) != 0 {
		t.Fatalf("restart re-emitted %d duplicate events", len(got))
	}
}
