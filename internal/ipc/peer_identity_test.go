package ipc

import "testing"

func TestPeerInteractiveUserRejectsServiceAndAnonymousAccounts(t *testing.T) {
	if (Peer{OK: true, PID: 4, SID: "S-1-5-18"}).InteractiveUser() {
		t.Fatal("SYSTEM must not count as the signed-in person")
	}
	if (Peer{OK: true, PID: 5, SID: "S-1-5-19"}).InteractiveUser() {
		t.Fatal("Local Service must not count as the signed-in person")
	}
	if (Peer{OK: true, PID: 6, SID: "S-1-5-7"}).InteractiveUser() {
		t.Fatal("anonymous must not count as the signed-in person")
	}
	if (Peer{OK: true, PID: 10, UID: 0}).InteractiveUser() {
		t.Fatal("root must not count as the signed-in person")
	}
}

func TestPeerInteractiveUserAcceptsLocalDomainAndAzureAccounts(t *testing.T) {
	azure := Peer{OK: true, PID: 20, SID: "S-1-12-1-1-2-3-4", Name: "Cory", Domain: "AzureAD", UPN: "cory@examplecorp.com"}
	if !azure.InteractiveUser() {
		t.Fatal("Azure AD caller should be interactive")
	}
	local := Peer{OK: true, PID: 21, SID: "S-1-5-21-1-2-3-1001", Name: "alex", Domain: "LAB-PC"}
	if !local.InteractiveUser() {
		t.Fatal("local caller should be interactive")
	}
	linux := Peer{OK: true, PID: 22, UID: 1000, Name: "finance"}
	if !linux.InteractiveUser() {
		t.Fatal("linux desktop caller should be interactive")
	}
}
