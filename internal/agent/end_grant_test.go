package agent

import (
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/policy"
)

func TestEndGrantRejectsUnknownOrForeignGrantOnThisEndpoint(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{
		EndpointID: "ep_local", Token: "tok", Server: "https://127.0.0.1:1",
		Grants: []policy.Grant{{ID: "gr_local", VendorID: "0781", ProductID: "5581", Serial: "OWN-1", ExpiresAt: "2099-01-01T00:00:00Z"}},
	}); err != nil {
		t.Fatal(err)
	}
	restore := stubSessions(t, func() []policy.AccessUser {
		return []policy.AccessUser{{UPN: "lab@example.com", SID: "S-1-5-21-1"}}
	})
	defer restore()
	handler := LocalHandler(dir)
	peer := ipc.Peer{OK: true, PID: 9, SID: "S-1-5-21-1", Name: "lab", UPN: "lab@example.com"}
	missing := handler(peer, ipc.Request{Op: "end-grant", GrantID: "gr_other_endpoint"})
	if missing.OK {
		t.Fatalf("foreign grant was accepted: %#v", missing)
	}
	empty := handler(peer, ipc.Request{Op: "end-grant"})
	if empty.OK {
		t.Fatalf("empty grant id was accepted: %#v", empty)
	}
}
