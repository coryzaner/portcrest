package platform

import "testing"

func TestClassifyWpdRndisPtp(t *testing.T) {
	class, _, bus := ClassifyWindows("WPD", `USB\Class_06`, "", `USB\VID_1111&PID_2222\PHONE`)
	if class != "mtp" || bus != "usb" {
		t.Fatalf("wpd: %s %s", class, bus)
	}
	class, _, _ = ClassifyWindows("", `USB\Class_06&SubClass_01&Prot_01`, "", "")
	if class != "ptp" {
		t.Fatalf("ptp: %s", class)
	}
	class, _, _ = ClassifyWindows("Net", "rndis USB\\Class_02&SubClass_06", "", "")
	if class != "usbnetwork" {
		t.Fatalf("rndis: %s", class)
	}
	if got, _ := ClassifyInterface("06", "01", "01", nil, false); got != "ptp" {
		t.Fatalf("linux ptp: %s", got)
	}
	if got, _ := ClassifyInterface("06", "01", "01", nil, false); got != "ptp" {
		t.Fatal(got)
	}
	if got, _ := ClassifyInterface("0a", "00", "00", nil, false); got != "usbnetwork" {
		t.Fatalf("linux rndis class: %s", got)
	}
	if got, _ := ClassifyInterface("02", "06", "00", nil, false); got != "usbnetwork" {
		t.Fatalf("linux cdc: %s", got)
	}
}
