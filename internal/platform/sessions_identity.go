package platform

import (
	"strings"

	"usbcontrol.dev/agent/internal/policy"
)

// Windows Terminal Services session states. Values match WTS_CONNECTSTATE_CLASS.
const (
	WTSActiveState       = 0
	WTSConnectedState    = 1
	WTSDisconnectedState = 4
	WTSIdleState         = 5
	WTSListenState       = 6
)

// WindowsSession is one interactive or disconnected logon reported by the OS.
type WindowsSession struct {
	SessionID uint32
	UserName  string
	Domain    string
	UPN       string
	SID       string
	State     uint32
	GroupIDs  []string
}

// WindowsLogon joins a domain and account into DOMAIN\user form.
// Azure AD / Entra accounts use AzureAD\user. Microsoft accounts use MicrosoftAccount\....
func WindowsLogon(domain, user string) string {
	user = strings.TrimSpace(user)
	domain = strings.TrimSpace(domain)
	if user == "" {
		return ""
	}
	if strings.Contains(user, `\`) || strings.Contains(user, "@") {
		return user
	}
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

// AccessUserFromWindowsSession maps a WTS session onto the policy identity used for USB decisions.
func AccessUserFromWindowsSession(session WindowsSession) policy.AccessUser {
	name := strings.TrimSpace(session.UserName)
	logon := WindowsLogon(session.Domain, name)
	upn := strings.TrimSpace(session.UPN)
	if upn == "" {
		upn = logon
	}
	user := policy.AccessUser{
		Name:   firstNonEmptySession(name, logon),
		Logon:  logon,
		UPN:    upn,
		SID:      strings.TrimSpace(session.SID),
		Locked:   !interactiveWindowsState(session.State) || name == "",
		GroupIDs: append([]string{}, session.GroupIDs...),
	}
	if user.SID != "" {
		user.ObjectID = policy.ObjectIDFromEntraSID(user.SID)
	}
	return user
}

// AccessUsersFromWindowsSessions drops empty service rows and keeps signed-in people.
func AccessUsersFromWindowsSessions(sessions []WindowsSession) []policy.AccessUser {
	out := make([]policy.AccessUser, 0, len(sessions))
	for _, session := range sessions {
		if strings.TrimSpace(session.UserName) == "" {
			continue
		}
		out = append(out, AccessUserFromWindowsSession(session))
	}
	return out
}

func interactiveWindowsState(state uint32) bool {
	return state == WTSActiveState
}

func firstNonEmptySession(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
