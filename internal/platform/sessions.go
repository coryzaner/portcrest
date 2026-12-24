package platform

import (
	"strings"

	"usbcontrol.dev/agent/internal/policy"
)

// ParseLoginctl reads `loginctl list-sessions --no-legend` lines: id uid user seat.
// Only seat0 is the interactive console. Other seats stay locked so they do not open storage.
func ParseLoginctl(text string) []policy.AccessUser {
	var users []policy.AccessUser
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := fields[2]
		if name == "" || strings.EqualFold(name, "user") {
			continue
		}
		user := policy.AccessUser{Name: name, UPN: name}
		seat := ""
		if len(fields) >= 4 {
			seat = fields[3]
		}
		if seat != "seat0" {
			user.Locked = true
		}
		users = append(users, user)
	}
	return users
}

// ParseQueryUser reads Windows `query user` rows. A disconnected session is not an interactive user.
func ParseQueryUser(text string) []policy.AccessUser {
	var users []policy.AccessUser
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, ">"))
		if line == "" || strings.HasPrefix(strings.ToLower(line), "username") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		state := ""
		for _, field := range fields[1:] {
			lower := strings.ToLower(field)
			if lower == "active" || lower == "disc" || lower == "listen" {
				state = lower
			}
		}
		user := policy.AccessUser{Name: fields[0], UPN: fields[0]}
		if state != "active" {
			user.Locked = true
		}
		users = append(users, user)
	}
	return users
}
