package platform

import "testing"

func TestParseBitLockerStatus(t *testing.T) {
	on := ParseBitLockerStatus("Conversion Status: Fully Encrypted\nProtection Status: On")
	if on == nil || !*on {
		t.Fatal("expected encrypted")
	}
	off := ParseBitLockerStatus("Conversion Status: Fully Decrypted\nProtection Status: Off")
	if off == nil || *off {
		t.Fatal("expected not encrypted")
	}
	if ParseBitLockerStatus("Volume not found") != nil {
		t.Fatal("unknown status should stay nil")
	}
	devices := []Observed{{Class: "storage", Mount: `E:\`}}
	AnnotateBitLocker(devices, func(mount string) *bool {
		if mount != `E:\` {
			return nil
		}
		value := true
		return &value
	})
	if devices[0].Encrypted == nil || !*devices[0].Encrypted {
		t.Fatal("volume was not annotated")
	}
}
