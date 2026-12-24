package scan

import (
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func TestDecideReleaseFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, outcome := range []string{"failed", "incomplete", ""} {
		rel := DecideRelease(Result{Result: outcome, Engine: "clamav"}, nil, Subject{}, now)
		if rel.Mount {
			t.Fatalf("%s mounted", outcome)
		}
	}
	infected := DecideRelease(Result{Result: "infected", Engine: "clamav", Detections: []Detection{{Name: "Test.Sample", SHA256: strings.Repeat("ab", 32), Path: "a.bin"}}}, nil, Subject{}, now)
	if infected.Mount || infected.Threat != "Test.Sample" {
		t.Fatalf("%+v", infected)
	}
	clean := DecideRelease(Result{Result: "clean", Engine: "clamav", FilesScanned: 3}, nil, Subject{}, now)
	if !clean.Mount || clean.Outcome != "clean" {
		t.Fatalf("%+v", clean)
	}
	other := DecideRelease(Result{Result: "clean", Engine: "defender"}, nil, Subject{}, now)
	if other.Mount || other.Outcome != "failed" {
		t.Fatalf("non open-source engine %+v", other)
	}
	for _, engine := range []string{"", "none", "NONE"} {
		blank := DecideRelease(Result{Result: "clean", Engine: engine}, nil, Subject{}, now)
		if blank.Mount || blank.Outcome != "failed" {
			t.Fatalf("engine %q mounted %+v", engine, blank)
		}
	}
}

func TestExceptionsAreAudited(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour).Format(time.RFC3339)
	past := now.Add(-time.Hour).Format(time.RFC3339)
	hash := strings.Repeat("cd", 32)
	exceptions := []policy.ScanException{
		{ID: "sx_expired", Kind: "serial", Serial: "OLD", Owner: "A", Reason: "old", ExpiresAt: past},
		{ID: "sx_serial", Kind: "serial", Serial: "DRIVE-1", Owner: "Ava", Reason: "lab drive", ExpiresAt: later},
		{ID: "sx_hash", Kind: "sha256", SHA256: hash, Owner: "Ava", Reason: "known file", ExpiresAt: later},
		{ID: "sx_path", Kind: "path", PathPattern: "*.log", Owner: "Ava", Reason: "logs", ExpiresAt: later},
		{ID: "sx_user", Kind: "user", UPN: "lab@example.com", Owner: "Ava", Reason: "lab user"},
		{ID: "sx_group", Kind: "group", GroupID: "g1", Owner: "Ava", Reason: "lab group"},
	}
	serial := DecideRelease(Result{Result: "infected", Engine: "clamav"}, exceptions, Subject{Serial: "drive-1"}, now)
	if !serial.Mount || serial.Outcome != "exempt" || serial.ExceptionID != "sx_serial" || !strings.Contains(serial.Summary, "Ava") {
		t.Fatalf("serial %+v", serial)
	}
	expired := DecideRelease(Result{Result: "infected", Engine: "clamav"}, exceptions, Subject{Serial: "OLD"}, now)
	if expired.Mount {
		t.Fatal("expired exception mounted")
	}
	user := DecideRelease(Result{Result: "failed"}, exceptions, Subject{UPNs: []string{"Lab@example.com"}}, now)
	if user.ExceptionID != "sx_user" {
		t.Fatalf("user %+v", user)
	}
	group := DecideRelease(Result{Result: "failed"}, exceptions, Subject{GroupIDs: []string{"g1"}}, now)
	if group.ExceptionID != "sx_group" {
		t.Fatalf("group %+v", group)
	}
	covered := DecideRelease(Result{Result: "infected", Engine: "clamav", Detections: []Detection{
		{Name: "Test.Sample", SHA256: hash, Path: "note.bin"},
		{Name: "Test.Other", SHA256: strings.Repeat("ef", 32), Path: "run.log"},
	}}, exceptions, Subject{}, now)
	if !covered.Mount || covered.Outcome != "exempt" {
		t.Fatalf("files %+v", covered)
	}
	partial := DecideRelease(Result{Result: "infected", Engine: "clamav", Detections: []Detection{
		{Name: "Test.Sample", SHA256: hash, Path: "note.bin"},
		{Name: "Test.Live", SHA256: strings.Repeat("11", 32), Path: "stay.bin"},
	}}, exceptions, Subject{}, now)
	if partial.Mount || partial.Threat != "Test.Live" {
		t.Fatalf("partial %+v", partial)
	}
	detail := EventDetail(serial, Result{Engine: "clamav", EngineVersion: "1", SignatureVersion: "daily", SignatureAgeHours: 4, FilesScanned: 2, DurationMs: 10})
	if !strings.Contains(detail, `"outcome":"exempt"`) || !strings.Contains(detail, "sx_serial") || strings.Contains(detail, "BEGIN PRIVATE") {
		t.Fatal(detail)
	}
}

func TestClamScanArgs(t *testing.T) {
	if strings.Join(ClamScanArgs("/media/usb"), " ") != "--no-summary /media/usb" {
		t.Fatal(ClamScanArgs("/media/usb"))
	}
}
