package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

type storageEnforcer struct {
	devices []platform.Observed
}

func (s storageEnforcer) Scan() ([]platform.Observed, error) { return s.devices, nil }
func (s storageEnforcer) Apply(policy.Document, []policy.Grant, []platform.Observed) error {
	return nil
}
func (s storageEnforcer) Watch(context.Context, chan<- struct{}) error { return nil }

func TestRunOnceDoesNotFailWhenStorageStaysAuthorized(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep_win", Server: "http://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRuntime(dir, Runtime{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	enforcer := storageEnforcer{devices: []platform.Observed{{
		VendorID: "18A5", ProductID: "0302", Serial: "25121113740766",
		Class: "storage", Name: "USB DISK", Instance: `USB\VID_18A5&PID_0302\25121113740766`,
		Authorized: "1",
	}}}
	if err := RunOnce(dir, enforcer); err != nil {
		t.Fatalf("enforcement verification must not fail the agent cycle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "seen-devices.json")); err != nil {
		t.Fatalf("seen-devices.json must be persisted during the cycle: %v", err)
	}
}

func TestRunOnceTreatsMissingWindowsAuthorizedFlagAsNonFatal(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep_win", Server: "http://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRuntime(dir, Runtime{DryRun: false}); err != nil {
		t.Fatal(err)
	}
	enforcer := storageEnforcer{devices: []platform.Observed{{
		VendorID: "18A5", ProductID: "0302", Serial: "25121113740766",
		Class: "storage", Name: "USB DISK", Instance: `USB\VID_18A5&PID_0302\25121113740766`,
	}}}
	err := RunOnce(dir, enforcer)
	if err != nil && strings.Contains(err.Error(), "still authorized") {
		t.Fatalf("Windows devices never report sysfs authorized=0; verification must stay non-fatal: %v", err)
	}
	if err != nil {
		t.Fatalf("RunOnce returned %v", err)
	}
}

func TestRunLoopKeepsGoingAfterCycleErrors(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep_win", Server: "http://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cycles := 0
	done := make(chan error, 1)
	go func() {
		done <- RunLoop(ctx, dir, storageEnforcer{devices: []platform.Observed{{
			Class: "storage", Instance: `USB\VID_18A5&PID_0302\1`, Authorized: "1",
		}}}, LoopOptions{
			Interval: time.Millisecond,
			AfterCycle: func(error) {
				cycles++
				if cycles >= 3 {
					cancel()
				}
			},
		})
	}()
	if err := <-done; err != nil {
		t.Fatalf("loop exited with %v", err)
	}
	if cycles < 3 {
		t.Fatalf("loop stopped after %d cycles", cycles)
	}
}
