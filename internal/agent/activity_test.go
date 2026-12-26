package agent

import (
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

func TestRecordScanCollapsesRepeatsAndLabelsDryRun(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	event := platform.Event{
		Type: "device.blocked", Decision: "block", RuleID: "rule-1", Detail: "default for removable storage",
		Device: policy.Device{VendorID: "abcd", ProductID: "1234", Serial: "S1", Class: "storage", Name: "Kingston"},
	}
	RecordScan(dir, []platform.Event{event}, "pol_lab", "Office", true, now)
	RecordScan(dir, []platform.Event{event}, "pol_lab", "Office", true, now.Add(5*time.Second))
	got := RecentEvents(dir)
	if len(got) != 1 {
		t.Fatalf("repeat scan wrote %d events", len(got))
	}
	if got[0].Action != "Audited (Dry-Run)" || got[0].PolicyName != "Office" || got[0].RuleID != "rule-1" {
		t.Fatalf("%#v", got[0])
	}
	event.Decision = "allow"
	event.Type = "device.allowed"
	RecordScan(dir, []platform.Event{event}, "pol_lab", "Office", false, now.Add(10*time.Second))
	got = RecentEvents(dir)
	if len(got) != 2 || got[0].Action != "Allowed" {
		t.Fatalf("%#v", got)
	}
}

func TestStatusReportsLastSyncPolicyAndActivity(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{
		EndpointID: "ep_tray", Token: "secret-token", KeyPEM: "PRIVATE KEY",
		AppliedPolicyVersion: 6, AppliedPolicyID: "pol_lab", AppliedPolicyName: "Office",
		LastSyncAt: time.Now().UTC().Format(time.RFC3339),
		Policy:     policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "block"}, USB: policy.USB{Rules: []policy.Rule{{ID: "r1"}}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRuntime(dir, Runtime{DryRun: true, ConsoleURL: "https://console.example"}); err != nil {
		t.Fatal(err)
	}
	RecordScan(dir, []platform.Event{{
		Type: "device.blocked", Decision: "block", RuleID: "r1", Detail: "usb rule",
		Device: policy.Device{Name: "Stick", VendorID: "1111", ProductID: "2222", Class: "storage"},
	}}, "pol_lab", "Office", true, time.Now().UTC())
	RecordRequest(dir, ipc.TrayRequest{Name: "Stick", Reason: "Need files", Minutes: 30, VendorID: "1111", ProductID: "2222", Class: "storage", Access: "write"})
	resp := LocalHandler(dir)(ipc.Peer{OK: true, PID: 1}, ipc.Request{Op: "status"})
	if !resp.OK || resp.SyncStatus == "" || resp.SyncStatus == "unknown" {
		t.Fatalf("%#v", resp)
	}
	if resp.LastSyncAt == "" || resp.PolicyName != "Office" || resp.DefaultPosture != "Block" {
		t.Fatalf("%#v", resp)
	}
	if !strings.Contains(resp.RuleSummary, "Office") || len(resp.Events) != 1 || len(resp.Requests) != 1 {
		t.Fatalf("%#v", resp)
	}
	raw := resp.PolicyHash + resp.Detail + resp.RuleSummary
	if strings.Contains(raw, "secret-token") || strings.Contains(raw, "PRIVATE") {
		t.Fatal("status leaked a secret")
	}
}

func TestDefaultPostureAndRuleSummary(t *testing.T) {
	if DefaultPosture(policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "write"}}) != "Allow" {
		t.Fatal("write")
	}
	if DefaultPosture(policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "read"}}) != "Read-Only" {
		t.Fatal("read")
	}
	if DefaultPosture(policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "audit"}}) != "Dry-Run" {
		t.Fatal("audit")
	}
	if DefaultPosture(policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "write"}, Removable: policy.Removable{ReadOnly: true}}) != "Read-Only" {
		t.Fatal("forced read-only")
	}
	summary := RuleSummary(policy.Document{USB: policy.USB{Rules: []policy.Rule{{ID: "a"}, {ID: "b"}}}, Storage: policy.StoragePolicy{Groups: []policy.StorageGroup{{ID: "g"}}}}, "Lab")
	if !strings.Contains(summary, "Lab") || !strings.Contains(summary, "2 USB rules") || !strings.Contains(summary, "1 storage group") {
		t.Fatal(summary)
	}
}
