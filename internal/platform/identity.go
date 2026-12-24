package platform

import (
	"strings"

	"usbcontrol.dev/agent/internal/policy"
)

// EnrichIdentity fills a console logon from sssctl output and an optional identity map.
// The server still has to resolve that hint. A miss stays a bare logon and fails closed there.
func EnrichIdentity(user policy.AccessUser, sssdText, mapping string) policy.AccessUser {
	logon := strings.TrimSpace(user.Name)
	if logon == "" {
		logon = strings.TrimSpace(user.UPN)
	}
	if user.Logon == "" {
		user.Logon = logon
	}
	upn, sid, objectID := ParseSSSD(sssdText)
	if upn != "" {
		user.UPN = upn
	}
	if sid != "" {
		user.SID = sid
	}
	if objectID != "" {
		user.ObjectID = objectID
	}
	mapUPN, mapSID := ParseIdentityMap(mapping, logon)
	if mapUPN != "" && (user.UPN == "" || strings.EqualFold(user.UPN, logon)) {
		user.UPN = mapUPN
	}
	if user.SID == "" && mapSID != "" {
		user.SID = mapSID
	}
	if user.ObjectID == "" {
		user.ObjectID = policy.ObjectIDFromEntraSID(user.SID)
	}
	return user
}

// ParseSSSD reads `sssctl user-show` lines. Keys are matched without regard to case.
func ParseSSSD(text string) (upn, sid, objectID string) {
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := splitIdentity(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "userprincipalname", "user principal name":
			upn = value
		case "objectsid", "object sid":
			sid = value
		case "entryuuid", "uniqueid", "objectguid", "object guid":
			objectID = value
		}
	}
	return upn, sid, objectID
}

// ParseIdentityMap reads `logon upn [sid]` lines. '#' starts a comment.
func ParseIdentityMap(text, logon string) (upn, sid string) {
	logon = strings.TrimSpace(logon)
	if logon == "" {
		return "", ""
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], logon) {
			continue
		}
		upn = fields[1]
		if len(fields) > 2 {
			sid = fields[2]
		}
	}
	return upn, sid
}

func splitIdentity(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	index := strings.IndexAny(line, ":=")
	if index <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:index])
	value := strings.TrimSpace(line[index+1:])
	if key == "" || value == "" {
		return "", "", false
	}
	return key, value, true
}

func safeAccount(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.HasPrefix(name, "-") || len(name) > 120 || strings.ContainsAny(name, " \t\n\r/") {
		return false
	}
	return true
}
