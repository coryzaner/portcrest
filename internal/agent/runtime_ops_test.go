package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

func TestAuthorizeStopRequiresPINWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	hash, err := HashUninstallPIN("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, State{EndpointID: "ep_lab", UninstallPINHash: hash, Server: "https://127.0.0.1:8443"}); err != nil {
		t.Fatal(err)
	}
	if StopAuthorized(dir) {
		t.Fatal("stop must be refused before the PIN is accepted")
	}
	if err := AuthorizeStop(dir, "wrong-horse"); err == nil {
		t.Fatal("wrong PIN must be rejected")
	}
	if err := AuthorizeStop(dir, "correct-horse"); err != nil {
		t.Fatal(err)
	}
	if !StopAuthorized(dir) {
		t.Fatal("accepted PIN must authorize one stop")
	}
	if StopAuthorized(dir) {
		t.Fatal("stop authorization is one-time")
	}
}

func TestStopOKFileCannotBypassUninstallPIN(t *testing.T) {
	dir := t.TempDir()
	hash, err := HashUninstallPIN("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, State{EndpointID: "ep_lab", UninstallPINHash: hash, Server: "https://127.0.0.1:8443"}); err != nil {
		t.Fatal(err)
	}
	resetStopTokenForTest()
	if err := os.WriteFile(stopAuthPath(dir), []byte("9999999999"), 0o600); err != nil {
		t.Fatal(err)
	}
	if StopAuthorized(dir) {
		t.Fatal("writing stop.ok must not bypass the uninstall PIN")
	}
	token, err := IssueStopToken(dir, "correct-horse")
	if err != nil || token == "" {
		t.Fatalf("pipe-verified PIN must mint an HMAC token: %v %q", err, token)
	}
	if !StopAuthorized(dir) {
		t.Fatal("HMAC token from the running agent must authorize stop")
	}
}

func TestCaptureForensicsHashesAllowedFiles(t *testing.T) {
	dir := t.TempDir()
	mount := t.TempDir()
	if err := os.WriteFile(filepath.Join(mount, "notes.txt"), []byte("lab notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := policy.Document{
		Storage:   policy.StoragePolicy{DefaultAccess: "write"},
		Forensics: policy.ForensicsSettings{Enabled: true, MaxFileBytes: 1 << 20, RetentionFiles: 20, RetentionBytes: 1 << 20},
	}
	user := policy.AccessUser{UPN: "alex@example.com", GroupIDs: []string{"finance"}}
	device := platform.Observed{Class: "storage", VendorID: "0781", ProductID: "5581", Serial: "LAB-1", Mount: mount}
	records := captureForensics(dir, doc, []platform.Observed{device}, []policy.AccessUser{user}, nil, policy.AccessComputer{EndpointID: "ep_lab"}, time.Now().UTC())
	if len(records) != 1 {
		t.Fatalf("records = %#v", records)
	}
	if records[0]["name"] != "notes.txt" || records[0]["user"] != "alex@example.com" || records[0]["serial"] != "LAB-1" {
		t.Fatalf("record = %#v", records[0])
	}
	again := captureForensics(dir, doc, []platform.Observed{device}, []policy.AccessUser{user}, nil, policy.AccessComputer{EndpointID: "ep_lab"}, time.Now().UTC())
	if len(again) != 0 {
		t.Fatalf("repeat capture should skip known files, got %#v", again)
	}
}
