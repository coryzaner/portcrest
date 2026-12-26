package tray

import (
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestParseRequestURIAcceptsSanitizedPrefill(t *testing.T) {
	got, err := ParseRequestURI("portcrest://request-exception?vendorId=0781&productId=5581&serial=STICK-1&class=storage&name=SanDisk%20Ultra")
	if err != nil {
		t.Fatal(err)
	}
	if got.VendorID != "0781" || got.ProductID != "5581" || got.Serial != "STICK-1" || got.Class != "storage" || got.Name != "SanDisk Ultra" {
		t.Fatalf("%#v", got)
	}
}

func TestParseRequestURIRejectsInjectionAndUnknownHosts(t *testing.T) {
	for _, raw := range []string{
		"https://request-exception?vendorId=0781",
		"portcrest://open?vendorId=0781",
		`portcrest://request-exception?vendorId=0781&serial=STICK-1&name=foo"%20&calc`,
		"portcrest://request-exception?vendorId=zzzz&productId=5581",
		"portcrest://request-exception?vendorId=0781&productId=5581&serial=STICK-1&class=storage&name=" + strings.Repeat("A", 200),
	} {
		if _, err := ParseRequestURI(raw); err == nil {
			t.Fatalf("accepted unsafe uri %q", raw)
		}
	}
}

func TestBuildRequestURIRoundTrip(t *testing.T) {
	event := ipc.TrayEvent{VendorID: "046d", ProductID: "c52b", Serial: "RX-1", Class: "hid", Name: "Logitech Unifying Receiver"}
	uri := BuildRequestURI(event)
	got, err := ParseRequestURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if got.VendorID != "046d" || got.ProductID != "c52b" || got.Serial != "RX-1" {
		t.Fatalf("%#v from %s", got, uri)
	}
}
