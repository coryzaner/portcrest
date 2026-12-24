package platform

import (
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func TestReviewDenialFollowsTheConsoleLogon(t *testing.T) {
	local := []policy.AccessUser{{Name: "plant", UPN: "plant"}}
	cached := []policy.AccessUser{{
		UPN: "plant@example.com", SID: "S-1-5-21-111-222-333-1102", Name: "Plant user", Logon: "plant",
		GroupIDs: []string{"read"},
	}}
	bound := BindSubjects(local, cached)
	if len(bound) != 1 || bound[0].UPN != "plant@example.com" || bound[0].Unresolved {
		t.Fatalf("%#v", bound)
	}
	doc := policy.Document{
		Storage:    policy.StoragePolicy{DefaultAccess: "write", Groups: []policy.StorageGroup{{GroupID: "read", Access: "read"}}},
		Exceptions: []policy.Exception{{ID: "deny", Kind: "user", Access: "deny", UPN: "plant@example.com", SID: "S-1-5-21-111-222-333-1102", Owner: "sec", Reason: "revoked"}},
	}
	device := policy.AccessDevice{VendorID: "1111", ProductID: "2222", Serial: "ABC"}
	got := policy.DecideStorage(doc, &bound[0], device, policy.AccessComputer{}, nil, time.Now())
	if got.Access != policy.LevelBlock || got.Reason != "explicit deny" {
		t.Fatalf("%#v", got)
	}
	unknown := BindSubjects([]policy.AccessUser{{Name: "contractor", UPN: "contractor"}}, cached)
	if len(unknown) != 1 || !unknown[0].Unresolved || len(unknown[0].GroupIDs) != 0 {
		t.Fatalf("%#v", unknown)
	}
	blocked := policy.DecideStorage(doc, &unknown[0], device, policy.AccessComputer{}, nil, time.Now())
	if blocked.Access != policy.LevelBlock || blocked.Reason != "unresolved user" {
		t.Fatalf("%#v", blocked)
	}
}
