package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type accessCase struct {
	Name      string           `json:"name"`
	Now       string           `json:"now"`
	Directory *[]DirectoryUser `json:"directory"`
	Policy    Document         `json:"policy"`
	User      *AccessUser      `json:"user"`
	Device    AccessDevice     `json:"device"`
	Computer  AccessComputer   `json:"computer"`
	Grants    []Grant          `json:"grants"`
	Want      StorageDecision  `json:"want"`
}

func TestStorageAccess(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "storage-access.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []accessCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 15 {
		t.Fatalf("expected storage cases, got %d", len(cases))
	}
	for _, item := range cases {
		now, err := time.Parse(time.RFC3339, item.Now)
		if err != nil {
			t.Fatal(err)
		}
		user := item.User
		if item.Directory != nil && user != nil && !user.Locked {
			resolved := ResolveUser(*item.Directory, *user)
			user = &resolved
		}
		got := DecideStorage(item.Policy, user, item.Device, item.Computer, item.Grants, now)
		if got != item.Want {
			t.Fatalf("%s\n got %#v\nwant %#v", item.Name, got, item.Want)
		}
	}
}

func TestUnresolvedSessionStaysStricter(t *testing.T) {
	doc := Document{Storage: StoragePolicy{DefaultAccess: "write"}}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	device := AccessDevice{VendorID: "1111", ProductID: "2222", Serial: "ABC"}
	computer := AccessComputer{EndpointID: "ep", Hostname: "pc"}
	users := []AccessUser{{UPN: "a@example.com"}, {UPN: "contractor", Unresolved: true, GroupIDs: []string{"write"}}}
	plan := MachinePlanFor(doc, users, computer, nil, now)
	if plan.Open || plan.Baseline != "block" || len(plan.Instances) != 0 {
		t.Fatalf("%#v", plan)
	}
	got := DecideStorage(doc, &users[1], device, computer, nil, now)
	if got.Reason != "unresolved user" || got.Access != LevelBlock {
		t.Fatalf("%#v", got)
	}
}

func TestStricterSessionWins(t *testing.T) {
	doc := Document{Storage: StoragePolicy{DefaultAccess: "block", Groups: []StorageGroup{{ID: "g", GroupID: "write", Access: "write"}}}}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	device := AccessDevice{VendorID: "1111", ProductID: "2222", Serial: "ABC"}
	computer := AccessComputer{EndpointID: "ep", Hostname: "pc"}
	write := DecideStorage(doc, &AccessUser{UPN: "a@b.c", SID: "S-1", GroupIDs: []string{"write"}}, device, computer, nil, now)
	blocked := DecideStorage(doc, &AccessUser{UPN: "b@b.c", SID: "S-2"}, device, computer, nil, now)
	combined := CombineStorage([]StorageDecision{write, blocked})
	if combined.Access != LevelBlock || combined.Scan != "skip" {
		t.Fatalf("%#v", combined)
	}
	if got := CombineStorage(nil); got.Reason != "no signed-in user" {
		t.Fatal(got.Reason)
	}
}
