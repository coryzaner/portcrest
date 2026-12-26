package policy

import (
	"testing"
	"time"
)

func TestOnlyBreakGlassFlagMatchesEveryUser(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	doc := Document{Storage: StoragePolicy{DefaultAccess: "block"}}
	user := AccessUser{UPN: "alex@example.com", SID: "S-1-5-21-1"}
	device := AccessDevice{VendorID: "0781", ProductID: "5581", Serial: "LAB-1"}
	computer := AccessComputer{EndpointID: "ep_lab", Hostname: "lab-win11"}
	star := DecideStorage(doc, &user, device, computer, []Grant{{ID: "gr_star", SubjectUPN: "*", Access: "write", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}}, now)
	if star.Access != LevelBlock {
		t.Fatalf("star subject without breakGlass must not match, got %#v", star)
	}
	named := DecideStorage(doc, &user, device, computer, []Grant{{ID: "break-glass", SubjectUPN: "*", Access: "write", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}}, now)
	if named.Access != LevelBlock {
		t.Fatalf("break-glass id without the flag must not match, got %#v", named)
	}
	glass := DecideStorage(doc, &user, device, computer, []Grant{{ID: "break-glass", BreakGlass: true, SubjectUPN: "*", Access: "write", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}}, now)
	if glass.Access != LevelWrite {
		t.Fatalf("breakGlass true must unlock storage, got %#v", glass)
	}
}
