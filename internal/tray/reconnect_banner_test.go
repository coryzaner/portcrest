package tray

import "testing"

func TestReconnectBannerWaitsForConsecutiveFailures(t *testing.T) {
	var state ReconnectState
	if state.Observe(false) {
		t.Fatal("a single failed poll must not show the reconnect banner")
	}
	if state.Observe(false) {
		t.Fatal("two failed polls must not show the reconnect banner yet")
	}
	if !state.Observe(false) {
		t.Fatal("three consecutive failed polls should show the amber reconnect banner")
	}
	if state.Observe(true) {
		t.Fatal("a successful poll must clear the reconnect banner immediately")
	}
	if state.Failures != 0 {
		t.Fatalf("failures = %d", state.Failures)
	}
}

func TestFormatLocalDateTimeUsesLocalClock(t *testing.T) {
	got := FormatLocalDateTime("2026-12-25T17:04:05Z")
	if got == "" || got == "—" || got == "2026-12-25T17:04:05Z" {
		t.Fatalf("expected a local timestamp, got %q", got)
	}
	if FormatLocalDateTime("") != "—" {
		t.Fatal(FormatLocalDateTime(""))
	}
}
