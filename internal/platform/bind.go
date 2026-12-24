package platform

import (
	"strings"

	"usbcontrol.dev/agent/internal/policy"
)

// BindSubjects copies the server's canonical person onto the console session that names them.
// A session the server could not resolve stays in the set and blocks storage.
func BindSubjects(local, cached []policy.AccessUser) []policy.AccessUser {
	active := policy.ActiveSessions(local)
	out := make([]policy.AccessUser, 0, len(active))
	for _, user := range active {
		match, ok := findSubject(user, cached)
		if !ok || match.Unresolved {
			user.GroupIDs = nil
			user.Unresolved = true
			if user.Logon == "" {
				user.Logon = firstNonEmpty(user.Name, user.UPN)
			}
			out = append(out, user)
			continue
		}
		if match.UPN != "" {
			user.UPN = match.UPN
		}
		if match.SID != "" {
			user.SID = match.SID
		}
		if match.ObjectID != "" {
			user.ObjectID = match.ObjectID
		}
		if match.Name != "" {
			user.Name = match.Name
		}
		user.Logon = firstNonEmpty(match.Logon, user.Logon, user.Name)
		user.GroupIDs = append([]string{}, match.GroupIDs...)
		user.RiskLevel = match.RiskLevel
		user.Unresolved = false
		out = append(out, user)
	}
	return out
}

func findSubject(user policy.AccessUser, cached []policy.AccessUser) (policy.AccessUser, bool) {
	for _, item := range cached {
		if samePerson(user, item) {
			return item, true
		}
	}
	return policy.AccessUser{}, false
}

func samePerson(left, right policy.AccessUser) bool {
	leftSID := strings.ToLower(strings.TrimSpace(left.SID))
	rightSID := strings.ToLower(strings.TrimSpace(right.SID))
	if leftSID != "" && rightSID != "" && leftSID != rightSID {
		return false
	}
	if leftSID != "" && leftSID == rightSID {
		return true
	}
	leftID := strings.ToLower(strings.TrimSpace(left.ObjectID))
	rightID := strings.ToLower(strings.TrimSpace(right.ObjectID))
	if leftID != "" && rightID != "" && leftID == rightID {
		return true
	}
	upn := strings.ToLower(strings.TrimSpace(left.UPN))
	other := strings.ToLower(strings.TrimSpace(right.UPN))
	if upn != "" && upn == other {
		return true
	}
	logon := strings.ToLower(firstNonEmpty(left.Logon, left.Name, left.UPN))
	cachedLogon := strings.ToLower(strings.TrimSpace(right.Logon))
	if logon != "" && cachedLogon != "" && logon == cachedLogon {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(left.Name))
	return name != "" && name == strings.ToLower(strings.TrimSpace(right.Name))
}
