package ipc

import "strings"

// InteractiveUser reports whether the IPC caller is a real signed-in person.
// Service, anonymous, and root identities are never treated as the console user.
func (p Peer) InteractiveUser() bool {
	if !p.OK || p.PID <= 0 {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(p.SID)) {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-7", "S-1-0-0":
		return false
	}
	if strings.TrimSpace(p.SID) != "" {
		return true
	}
	return p.UID > 0
}
