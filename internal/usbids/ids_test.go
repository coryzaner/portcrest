package usbids

import "testing"

func TestLookupKnownVendorAndProduct(t *testing.T) {
	vendor, product := Lookup("046d", "c52b")
	if vendor != "Logitech" || product != "Unifying Receiver" {
		t.Fatalf("got %q %q", vendor, product)
	}
	vendor, product = Lookup("0781", "5581")
	if vendor != "SanDisk" || product != "Ultra" {
		t.Fatalf("sandisk got %q %q", vendor, product)
	}
}

func TestLookupVendorFallbackWhenProductUnknown(t *testing.T) {
	vendor, product := Lookup("046D", "ffff")
	if vendor != "Logitech" {
		t.Fatalf("vendor fallback = %q", vendor)
	}
	if product != "" {
		t.Fatalf("unknown product should be empty, got %q", product)
	}
}

func TestFriendlyNameReplacesGenericWindowsLabels(t *testing.T) {
	got := FriendlyName("046d", "c52b", "USB Composite Device")
	if got != "Logitech Unifying Receiver" {
		t.Fatalf("composite = %q", got)
	}
	got = FriendlyName("0781", "5581", "USB Mass Storage Device")
	if got != "SanDisk Ultra" {
		t.Fatalf("mass storage = %q", got)
	}
	kept := FriendlyName("0781", "5581", "Lab archive stick")
	if kept != "Lab archive stick" {
		t.Fatalf("specific Windows name was replaced: %q", kept)
	}
}

func TestLookupRejectsEmptyAndMalformedIDs(t *testing.T) {
	if vendor, product := Lookup("", ""); vendor != "" || product != "" {
		t.Fatalf("empty ids resolved to %q %q", vendor, product)
	}
	if vendor, product := Lookup("zzzz", "c52b"); vendor != "" || product != "" {
		t.Fatalf("malformed vendor resolved to %q %q", vendor, product)
	}
	if vendor, product := Lookup("046d", "not-hex"); vendor != "Logitech" || product != "" {
		t.Fatalf("malformed product = %q %q", vendor, product)
	}
	if got := FriendlyName("", "", "USB Composite Device"); got != "USB Composite Device" {
		t.Fatalf("generic name without ids = %q", got)
	}
	if !IsGenericName("USB Mass Storage Device") || IsGenericName("SanDisk Ultra") {
		t.Fatal("generic name detection failed")
	}
}
