package agent

import (
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/policy"
)

func TestAccessRequestUsesTheIPCCallerAndIgnoresSpoofedSubject(t *testing.T) {
	dir := enrolledRequestDir(t)
	sessionsWereRead := false
	restore := stubSessions(t, func() []policy.AccessUser {
		sessionsWereRead = true
		return nil
	})
	defer restore()

	resp := LocalHandler(dir)(ipc.Peer{
		OK: true, PID: 4242, SID: "S-1-12-1-9-8-7-6",
		Name: "Cory", Domain: "AzureAD", Logon: `AzureAD\Cory`, UPN: "cory@examplecorp.com",
	}, ipc.Request{
		Op: "request", Reason: "Need the lab stick", Minutes: 30,
		VendorID: "abcd", ProductID: "1234", Serial: "S1", ClassName: "storage", Name: "Kingston",
		SubjectUPN: "attacker@example.com", SubjectSID: "S-1-5-21-0-0-0-500",
	})
	if strings.Contains(resp.Error, "Sign in on this computer") {
		t.Fatalf("interactive tray caller was treated as signed out: %#v", resp)
	}
	if sessionsWereRead && strings.Contains(strings.ToLower(resp.Error), "signed") {
		t.Fatalf("request fell back to empty sessions: %#v", resp)
	}
}

func TestAccessRequestAcceptsLocalAndDomainCallers(t *testing.T) {
	dir := enrolledRequestDir(t)
	restore := stubSessions(t, func() []policy.AccessUser { return nil })
	defer restore()

	for _, peer := range []ipc.Peer{
		{OK: true, PID: 11, SID: "S-1-5-21-10-20-30-1001", Name: "alex", Domain: "LAB-PC", Logon: `LAB-PC\alex`},
		{OK: true, PID: 12, SID: "S-1-5-21-11-22-33-1101", Name: "finance", Domain: "CORP", Logon: `CORP\finance`, UPN: "finance@example.com"},
		{OK: true, PID: 13, SID: "S-1-5-21-10-20-30-1002", Name: "pat", Domain: "MicrosoftAccount", UPN: "pat@example.com"},
	} {
		resp := LocalHandler(dir)(peer, ipc.Request{Op: "request", Reason: "Need USB", Minutes: 15, ClassName: "storage", Name: "Drive"})
		if strings.Contains(resp.Error, "Sign in on this computer") {
			t.Fatalf("peer %#v was treated as signed out: %#v", peer, resp)
		}
	}
}

func TestAccessRequestFallsBackToTheInteractiveSessionWhenTheCallerIsTheService(t *testing.T) {
	dir := enrolledRequestDir(t)
	restore := stubSessions(t, func() []policy.AccessUser {
		return []policy.AccessUser{{
			Name: "Cory", Logon: `AzureAD\Cory`, UPN: "cory@examplecorp.com", SID: "S-1-12-1-9-8-7-6",
		}}
	})
	defer restore()

	resp := LocalHandler(dir)(ipc.Peer{OK: true, PID: 4, SID: "S-1-5-18", Name: "SYSTEM", Domain: "NT AUTHORITY"}, ipc.Request{
		Op: "request", Reason: "Need USB", Minutes: 15, ClassName: "storage", Name: "Drive",
		SubjectUPN: "spoof@example.com",
	})
	if strings.Contains(resp.Error, "Sign in on this computer") {
		t.Fatalf("interactive session was ignored: %#v", resp)
	}
}

func TestAccessRequestStillRequiresASignedInUser(t *testing.T) {
	dir := enrolledRequestDir(t)
	restore := stubSessions(t, func() []policy.AccessUser { return nil })
	defer restore()

	resp := LocalHandler(dir)(ipc.Peer{OK: true, PID: 4, SID: "S-1-5-18"}, ipc.Request{
		Op: "request", Reason: "Need USB", Minutes: 15,
	})
	if resp.OK || resp.Error != "Sign in on this computer before requesting access." {
		t.Fatalf("%#v", resp)
	}
}

func enrolledRequestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep_req", Token: "tok", Server: "https://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func stubSessions(t *testing.T, fn func() []policy.AccessUser) func() {
	t.Helper()
	prev := readInteractiveSessions
	readInteractiveSessions = fn
	return func() { readInteractiveSessions = prev }
}
