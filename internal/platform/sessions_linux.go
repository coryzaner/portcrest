//go:build linux

package platform

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func ReadSessions() []policy.AccessUser {
	out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		return nil
	}
	users := ParseLoginctl(string(out))
	mapping := readIdentityMap()
	for i := range users {
		if users[i].Locked || !safeAccount(users[i].Name) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		sssd, _ := exec.CommandContext(ctx, "sssctl", "user-show", users[i].Name).Output()
		cancel()
		users[i] = EnrichIdentity(users[i], string(sssd), mapping)
		users[i].GroupIDs = linuxGroups(users[i].Name)
	}
	return users
}

func linuxGroups(name string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "id", "-nG", name).Output()
	if err != nil {
		return nil
	}
	return strings.Fields(string(out))
}

func readIdentityMap() string {
	path := os.Getenv("USBC_IDENTITY_MAP")
	if path == "" {
		path = "/etc/usb-control/identity.map"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}
