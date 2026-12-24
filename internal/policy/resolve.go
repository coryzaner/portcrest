package policy

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// DirectoryUser is one person from Entra or Active Directory.
type DirectoryUser struct {
	ID       string `json:"id"`
	UPN      string `json:"upn"`
	SID      string `json:"sid"`
	Name     string `json:"name"`
	ObjectID string `json:"objectId"`
	SAM      string `json:"sam"`
}

// ResolveUser rewrites a console session to the one directory person it names.
// Anything else is unresolved: group ids are dropped and storage stays blocked.
func ResolveUser(directory []DirectoryUser, session AccessUser) AccessUser {
	if session.Logon == "" {
		session.Logon = firstText(session.Name, session.UPN)
	}
	match, ok := oneUser(directory, session)
	if !ok {
		session.GroupIDs = nil
		session.Unresolved = true
		if strings.TrimSpace(session.UPN) == "" {
			session.UPN = session.Logon
		}
		return session
	}
	session.UPN = match.UPN
	session.SID = match.SID
	if match.Name != "" {
		session.Name = match.Name
	}
	session.ObjectID = firstText(match.ObjectID, match.ID)
	session.Unresolved = false
	return session
}

func oneUser(directory []DirectoryUser, session AccessUser) (DirectoryUser, bool) {
	if len(directory) == 0 {
		return DirectoryUser{}, false
	}
	upn := strings.ToLower(strings.TrimSpace(session.UPN))
	sid := strings.ToLower(strings.TrimSpace(session.SID))
	objectID := strings.ToLower(strings.TrimSpace(firstText(session.ObjectID, ObjectIDFromEntraSID(session.SID))))
	name := strings.ToLower(strings.TrimSpace(session.Name))
	strong := uniqueUsers(filterUsers(directory, func(user DirectoryUser) bool {
		return strongUser(user, sid, objectID)
	}))
	if sid != "" || objectID != "" {
		if len(strong) != 1 || !agrees(strong[0], upn) {
			return DirectoryUser{}, false
		}
		return strong[0], true
	}
	if strings.Contains(upn, "@") {
		matches := uniqueUsers(filterUsers(directory, func(user DirectoryUser) bool {
			return strings.EqualFold(user.UPN, upn)
		}))
		if len(matches) != 1 {
			return DirectoryUser{}, false
		}
		return matches[0], true
	}
	logon := upn
	if logon == "" {
		logon = name
	}
	if logon == "" {
		return DirectoryUser{}, false
	}
	byLogon := uniqueUsers(filterUsers(directory, func(user DirectoryUser) bool {
		return logonKey(user, logon)
	}))
	if len(byLogon) == 1 {
		return byLogon[0], true
	}
	if len(byLogon) > 1 {
		return DirectoryUser{}, false
	}
	byName := uniqueUsers(filterUsers(directory, func(user DirectoryUser) bool {
		return strings.EqualFold(user.Name, logon)
	}))
	if len(byName) != 1 {
		return DirectoryUser{}, false
	}
	return byName[0], true
}

func agrees(user DirectoryUser, upn string) bool {
	if upn == "" {
		return true
	}
	if strings.Contains(upn, "@") {
		return strings.EqualFold(user.UPN, upn)
	}
	return logonKey(user, upn)
}

func logonKey(user DirectoryUser, logon string) bool {
	local := strings.ToLower(user.UPN)
	if at := strings.IndexByte(local, '@'); at >= 0 {
		local = local[:at]
	}
	sam := strings.ToLower(strings.TrimSpace(user.SAM))
	return (local != "" && local == logon) || (sam != "" && sam == logon)
}

func strongUser(user DirectoryUser, sid, objectID string) bool {
	values := map[string]bool{}
	for _, value := range []string{user.SID, user.ObjectID, user.ID} {
		text := strings.ToLower(strings.TrimSpace(value))
		if text != "" {
			values[text] = true
		}
	}
	if sid != "" && values[sid] {
		return true
	}
	return objectID != "" && values[objectID]
}

func filterUsers(users []DirectoryUser, match func(DirectoryUser) bool) []DirectoryUser {
	var out []DirectoryUser
	for _, user := range users {
		if match(user) {
			out = append(out, user)
		}
	}
	return out
}

func uniqueUsers(users []DirectoryUser) []DirectoryUser {
	seen := map[string]DirectoryUser{}
	var order []string
	for _, user := range users {
		key := strings.ToLower(firstText(user.ID, user.UPN, user.SID))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = user
		order = append(order, key)
	}
	out := make([]DirectoryUser, 0, len(order))
	for _, key := range order {
		out = append(out, seen[key])
	}
	return out
}

func firstText(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// ObjectIDFromEntraSID reads an Entra cloud SID (S-1-12-1-...) back into an object id.
func ObjectIDFromEntraSID(sid string) string {
	parts := strings.Split(strings.TrimSpace(sid), "-")
	if len(parts) != 8 || parts[0] != "S" || parts[1] != "1" || parts[2] != "12" || parts[3] != "1" {
		return ""
	}
	var raw [16]byte
	for i := 0; i < 4; i++ {
		value, err := strconv.ParseUint(parts[4+i], 10, 32)
		if err != nil {
			return ""
		}
		binary.LittleEndian.PutUint32(raw[i*4:], uint32(value))
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.LittleEndian.Uint32(raw[0:4]),
		binary.LittleEndian.Uint16(raw[4:6]),
		binary.LittleEndian.Uint16(raw[6:8]),
		binary.BigEndian.Uint16(raw[8:10]),
		raw[10:16])
}
