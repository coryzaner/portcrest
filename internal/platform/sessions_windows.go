//go:build windows

package platform

import (
	"os/exec"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/policy"
)

func ReadSessions() []policy.AccessUser {
	out, err := exec.Command("query", "user").Output()
	if err != nil {
		return nil
	}
	users := ParseQueryUser(string(out))
	for i := range users {
		if users[i].Locked || !safeAccount(users[i].Name) {
			continue
		}
		users[i] = lookupWindowsIdentity(users[i])
	}
	return users
}

func lookupWindowsIdentity(user policy.AccessUser) policy.AccessUser {
	user.Logon = user.Name
	sid, _, _, err := windows.LookupSID("", user.Name)
	if err != nil || sid == nil {
		return user
	}
	user.SID = sid.String()
	user.ObjectID = policy.ObjectIDFromEntraSID(user.SID)
	return user
}
