package platform

import (
	"testing"

	"usbcontrol.dev/agent/internal/policy"
)

func TestWindowsLogonFormatsAzureADLocalAndDomainAccounts(t *testing.T) {
	if got := WindowsLogon("AzureAD", "Cory"); got != `AzureAD\Cory` {
		t.Fatalf("Azure AD logon = %q", got)
	}
	if got := WindowsLogon("MicrosoftAccount", "cory@example.com"); got != "cory@example.com" {
		t.Fatalf("Microsoft account logon = %q", got)
	}
	if got := WindowsLogon("LAB-PC", "alex"); got != `LAB-PC\alex` {
		t.Fatalf("local logon = %q", got)
	}
	if got := WindowsLogon("CORP", "finance"); got != `CORP\finance` {
		t.Fatalf("domain logon = %q", got)
	}
	if got := WindowsLogon("", "alex"); got != "alex" {
		t.Fatalf("bare logon = %q", got)
	}
}

func TestAccessUserFromWindowsSessionResolvesAzureADLocalDomainAndUPN(t *testing.T) {
	azure := AccessUserFromWindowsSession(WindowsSession{
		UserName: "Cory", Domain: "AzureAD", UPN: "cory@examplecorp.com",
		SID: "S-1-12-1-111-222-333-444", State: WTSActiveState, SessionID: 1,
	})
	if azure.Locked || azure.Logon != `AzureAD\Cory` || azure.UPN != "cory@examplecorp.com" || azure.SID != "S-1-12-1-111-222-333-444" {
		t.Fatalf("Azure AD session %#v", azure)
	}
	if azure.ObjectID == "" && policy.ObjectIDFromEntraSID(azure.SID) != azure.ObjectID {
		t.Fatalf("Azure AD object id %#v", azure)
	}

	local := AccessUserFromWindowsSession(WindowsSession{
		UserName: "alex", Domain: "LAB-PC", SID: "S-1-5-21-10-20-30-1001", State: WTSActiveState,
	})
	if local.Locked || local.Logon != `LAB-PC\alex` || local.SID != "S-1-5-21-10-20-30-1001" {
		t.Fatalf("local session %#v", local)
	}
	if local.UPN != `LAB-PC\alex` && local.UPN != "alex" {
		t.Fatalf("local UPN fallback %#v", local)
	}

	domain := AccessUserFromWindowsSession(WindowsSession{
		UserName: "finance", Domain: "CORP", UPN: "finance@example.com",
		SID: "S-1-5-21-11-22-33-1101", State: WTSActiveState,
	})
	if domain.Locked || domain.UPN != "finance@example.com" || domain.Logon != `CORP\finance` {
		t.Fatalf("domain session %#v", domain)
	}

	upnOnly := AccessUserFromWindowsSession(WindowsSession{
		UserName: "pat", Domain: "AzureAD", UPN: "pat@examplecorp.com", State: WTSActiveState,
	})
	if upnOnly.UPN != "pat@examplecorp.com" || upnOnly.Locked {
		t.Fatalf("UPN session %#v", upnOnly)
	}
}

func TestWTSActiveSessionIsSignedInAndDisconnectedIsLocked(t *testing.T) {
	active := AccessUserFromWindowsSession(WindowsSession{UserName: "Cory", Domain: "AzureAD", State: WTSActiveState})
	if active.Locked || active.Name == "" {
		t.Fatalf("active session %#v", active)
	}
	disc := AccessUserFromWindowsSession(WindowsSession{UserName: "Cory", Domain: "AzureAD", State: WTSDisconnectedState})
	if !disc.Locked {
		t.Fatalf("disconnected session %#v", disc)
	}
	listen := AccessUserFromWindowsSession(WindowsSession{UserName: "", Domain: "", State: WTSListenState})
	if listen.Name != "" || !listen.Locked {
		t.Fatalf("listen session %#v", listen)
	}
}

func TestInteractiveWindowsSessionsSkipEmptyServiceRows(t *testing.T) {
	users := AccessUsersFromWindowsSessions([]WindowsSession{
		{SessionID: 0, UserName: "", State: WTSDisconnectedState},
		{SessionID: 1, UserName: "Cory", Domain: "AzureAD", UPN: "cory@examplecorp.com", SID: "S-1-12-1-1-2-3-4", State: WTSActiveState},
		{SessionID: 2, UserName: "alex", Domain: "LAB-PC", SID: "S-1-5-21-1-2-3-1001", State: WTSDisconnectedState},
	})
	active := policy.ActiveSessions(users)
	if len(active) != 1 || active[0].UPN != "cory@examplecorp.com" {
		t.Fatalf("active %#v from %#v", active, users)
	}
}

func TestParseQueryUserReadsAzureADAndMarksDisconnectedLocked(t *testing.T) {
	text := " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n" +
		">AzureAD\\Cory         console             1  Active      none   12/25/2026 10:00 AM\n" +
		" LAB-PC\\alex                               2  Disc      1:02    12/24/2026 5:00 PM\n"
	users := ParseQueryUser(text)
	if len(users) != 2 {
		t.Fatalf("%#v", users)
	}
	if users[0].Name != `AzureAD\Cory` || users[0].Locked {
		t.Fatalf("active %#v", users[0])
	}
	if users[1].Name != `LAB-PC\alex` || !users[1].Locked {
		t.Fatalf("disc %#v", users[1])
	}
}
