package tray

import (
	"errors"
	"strings"
	"testing"
)

func TestRestartServiceAlwaysStartsAfterStop(t *testing.T) {
	var calls []string
	result := RestartService(RestartHooks{
		Elevated: func() bool { return true },
		Stop: func() error {
			calls = append(calls, "stop")
			return nil
		},
		Start: func() error {
			calls = append(calls, "start")
			return nil
		},
		WaitRunning: func() error {
			calls = append(calls, "wait")
			return nil
		},
		AuthorizeStop: func(pin string) error { return nil },
	}, "")
	if !result.OK {
		t.Fatalf("restart failed: %s", result.Error)
	}
	if strings.Join(calls, ",") != "stop,start,wait" {
		t.Fatalf("restart sequence = %v", calls)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "restart") {
		t.Fatalf("missing restart status: %s", result.Detail)
	}
}

func TestRestartServiceStartsEvenWhenStopFailsAfterPartialStop(t *testing.T) {
	started := false
	result := RestartService(RestartHooks{
		Elevated:      func() bool { return true },
		Stop:          func() error { return errors.New("stop timed out") },
		Start:         func() error { started = true; return nil },
		WaitRunning:   func() error { return nil },
		AuthorizeStop: func(pin string) error { return nil },
	}, "")
	if !started {
		t.Fatal("service must be started again even if stop reported an error")
	}
	if result.OK {
		t.Fatal("a failed stop should still surface an error after recovery start")
	}
}

func TestRestartServiceRequiresElevationWhenUnelevated(t *testing.T) {
	elevated := false
	result := RestartService(RestartHooks{
		Elevated: func() bool { return false },
		Elevate: func() error {
			elevated = true
			return nil
		},
		Stop:          func() error { t.Fatal("unelevated tray must not stop the service itself"); return nil },
		Start:         func() error { t.Fatal("unelevated tray must not start the service itself"); return nil },
		WaitRunning:   func() error { return nil },
		AuthorizeStop: func(pin string) error { return nil },
	}, "")
	if !elevated {
		t.Fatal("unelevated restart must prompt for elevation")
	}
	if !result.OK {
		t.Fatalf("elevation handoff failed: %s", result.Error)
	}
}

func TestRestartServiceNeverDisablesEnforcement(t *testing.T) {
	result := RestartService(RestartHooks{
		Elevated:      func() bool { return true },
		Stop:          func() error { return nil },
		Start:         func() error { return errors.New("start failed") },
		WaitRunning:   func() error { return nil },
		AuthorizeStop: func(pin string) error { return nil },
		Disable:       func() error { t.Fatal("restart must never disable the service"); return nil },
	}, "")
	if result.OK {
		t.Fatal("failed start must be reported")
	}
}

func TestRestartAppRelaunchesWithoutKeepingTheOldProcess(t *testing.T) {
	released := false
	relaunched := false
	exited := false
	result := RestartApp(AppRestartHooks{
		ReleaseSingleton: func() { released = true },
		Relaunch:         func() error { relaunched = true; return nil },
		Exit:             func() { exited = true },
	})
	if !result.OK || !released || !relaunched || !exited {
		t.Fatalf("restart app = %+v released=%v relaunched=%v exited=%v", result, released, relaunched, exited)
	}
}
