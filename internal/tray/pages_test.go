package tray

import (
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestPolicyDetailsRendersLivePolicyWhenConnected(t *testing.T) {
	view := FromResponse(ipc.Response{
		OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: true,
		PolicyName: "New policy", PolicyVersion: 1, DefaultPosture: "Block",
		RuleSummary: "New policy · 0 USB rules · 0 storage groups · 0 exceptions",
		SyncStatus:  "Synced", LastSyncAt: "2026-12-25T13:12:00Z",
	}, nil, "")
	text := PolicyDetailsText(view)
	for _, want := range []string{"New policy", "Version: 1", "Dry-Run", "Block", "0 USB rules", "0 storage groups", "0 exceptions"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %s", want, text)
		}
	}
	if strings.Contains(text, "Connecting to the PortCrest agent service") {
		t.Fatal(text)
	}
}

func TestAccessRequestsAndActivityAndUnlockViewModels(t *testing.T) {
	requests := RequestRows([]ipc.TrayRequest{{
		ID: "req_1", SubmittedAt: "2026-12-25T13:12:00Z", Name: "Kingston", Access: "write",
		Minutes: 30, Status: "pending", Reason: "Need files",
	}})
	if len(requests) != 1 || !strings.Contains(requests[0], "Kingston") || !strings.Contains(requests[0], "pending") || !strings.Contains(requests[0], "req_1") || !strings.Contains(requests[0], "Read & Write") {
		t.Fatalf("%#v", requests)
	}
	if AccessLabel("write") != "Read & Write" || AccessLabel("read") != "Read-Only" {
		t.Fatal(AccessLabel("write"))
	}
	if PostureLabel(View{DefaultPosture: "Block", DryRun: true}) != "Block (Dry-Run)" {
		t.Fatal(PostureLabel(View{DefaultPosture: "Block", DryRun: true}))
	}
	emptyRequests := RequestRows(nil)
	if len(emptyRequests) != 1 || !strings.Contains(emptyRequests[0], "No access requests") {
		t.Fatalf("%#v", emptyRequests)
	}

	rows := ActivityRows([]ipc.TrayEvent{{
		ObservedAt: "2026-12-25T13:12:00Z", Name: "Stick", VendorID: "abcd", ProductID: "1234",
		Serial: "S1", Action: "Allowed", PolicyName: "Office", RuleID: "r1",
	}}, "all", "stick")
	if len(rows) != 1 || rows[0][1] != "Stick" || !strings.Contains(rows[0][2], "abcd:1234") || rows[0][3] != "Allowed" {
		t.Fatalf("%#v", rows)
	}

	help := UnlockHelp(FromResponse(ipc.Response{OK: true, EndpointID: "ep_1", Hostname: "lab"}, nil, ""))
	if !strings.Contains(strings.ToLower(help), "unlock") {
		t.Fatal(help)
	}
	if RequestSubmittedMessage("req_9", "2026-12-25T13:12:00Z") != "Request req_9 submitted at 13:12" && !strings.Contains(RequestSubmittedMessage("req_9", "2026-12-25T13:12:00Z"), "req_9") {
		t.Fatal(RequestSubmittedMessage("req_9", "2026-12-25T13:12:00Z"))
	}
}

func TestResolvePollKeepsLastGoodStatusOnTransientErrors(t *testing.T) {
	good := FromResponse(ipc.Response{OK: true, Hostname: "lab-win11", EndpointID: "ep_1", DryRun: true, PolicyVersion: 1, PolicyName: "New policy"}, nil, "")
	held := ResolvePoll(good, ipc.Response{}, errString("the agent service is not running"), "")
	if !held.Connected || !held.Enrolled || held.Mode != "Dry-Run" || held.Enrollment != "Enrolled" {
		t.Fatalf("%#v", held)
	}
	unenrolled := ResolvePoll(good, ipc.Response{OK: false, Error: "This computer is not enrolled."}, errString("This computer is not enrolled."), "")
	if unenrolled.Enrolled || unenrolled.Enrollment != "Not enrolled" {
		t.Fatalf("%#v", unenrolled)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
