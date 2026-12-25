package platform

import "testing"

func TestMachineIDIsStableWhenSourcesExist(t *testing.T) {
	first := MachineID()
	second := MachineID()
	if first != second {
		t.Fatalf("machine id changed: %q vs %q", first, second)
	}
}
