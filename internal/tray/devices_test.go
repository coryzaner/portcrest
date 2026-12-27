package tray

import (
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestThumbDrivePreferredOverBluetooth(t *testing.T) {
	devices := []ipc.TrayDevice{
		{Name: "Cambridge Silicon Radio", Class: "bluetooth", VendorID: "0a12", ProductID: "0001"},
		{Name: "Kingston DataTraveler", Class: "storage", Serial: "ABC", VendorID: "0951", ProductID: "1666"},
	}
	sorted := SortTrayDevices(devices)
	if !IsMassStorage(sorted[0]) {
		t.Fatalf("storage should sort first, got %+v", sorted[0])
	}
	if DefaultTrayDeviceIndex(devices, "") != 1 && DefaultTrayDeviceIndex(sorted, "") != 0 {
		t.Fatal("default should pick the thumb drive")
	}
	if DeviceTypeLabel(devices[1]) != "USB storage" {
		t.Fatal(DeviceTypeLabel(devices[1]))
	}
}
