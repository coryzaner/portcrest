package agent

import (
	"testing"
)

func TestRebootNowRequiresPendingPatchReboot(t *testing.T) {
	dir := t.TempDir()
	denied := localRebootNow(dir)
	if denied.OK || denied.Error == "" {
		t.Fatalf("reboot-now without pending state must be rejected: %#v", denied)
	}
	if err := saveRebootState(dir, rebootState{Required: true, Detail: "patch", MaxDeferrals: 1}); err != nil {
		t.Fatal(err)
	}
	ok := localRebootNow(dir)
	if !ok.OK {
		t.Fatalf("pending reboot should be honored: %#v", ok)
	}
}

func TestSnoozeHonorsConfiguredDeferralCap(t *testing.T) {
	dir := t.TempDir()
	if err := saveRebootState(dir, rebootState{Required: true, MaxDeferrals: 1}); err != nil {
		t.Fatal(err)
	}
	if err := snoozeReboot(dir, 1); err != nil {
		t.Fatal(err)
	}
	if err := snoozeReboot(dir, 1); err == nil {
		t.Fatal("second snooze must hit the configured cap")
	}
}
