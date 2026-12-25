package platform

import (
	"testing"

	"usbcontrol.dev/agent/internal/policy"
)

func TestEventsOnChangeEmitsOnlyStateChanges(t *testing.T) {
	ResetSeenDevices()
	first := []Event{{Type: "device.blocked", Decision: "block", Device: policy.Device{VendorID: "046d", ProductID: "c52b", Serial: "A", Class: "hid"}}}
	if got := EventsOnChange(first); len(got) != 1 {
		t.Fatalf("first sighting = %d", len(got))
	}
	if got := EventsOnChange(first); len(got) != 0 {
		t.Fatalf("repeat poll = %d", len(got))
	}
	changed := []Event{{Type: "device.allowed", Decision: "allow", Device: policy.Device{VendorID: "046d", ProductID: "c52b", Serial: "A", Class: "hid"}}}
	if got := EventsOnChange(changed); len(got) != 1 || got[0].Decision != "allow" {
		t.Fatalf("decision change = %#v", got)
	}
	if got := EventsOnChange(nil); len(got) != 1 || got[0].Type != "device.removed" {
		t.Fatalf("removal = %#v", got)
	}
}
