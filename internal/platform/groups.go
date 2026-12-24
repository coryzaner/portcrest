package platform

import "strings"

// ParseDomainGroups reads lines of "SID|DOMAIN\\Name" from the Windows token.
// Only domain SIDs (S-1-5-21-) are kept. Built-in local groups are left out.
func ParseDomainGroups(output string) []string {
	seen := map[string]bool{}
	var groups []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || seen[strings.ToLower(value)] {
			return
		}
		seen[strings.ToLower(value)] = true
		groups = append(groups, value)
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sid, name, _ := strings.Cut(line, "|")
		sid = strings.TrimSpace(sid)
		name = strings.TrimSpace(name)
		if !strings.HasPrefix(sid, "S-1-5-21-") {
			continue
		}
		add(sid)
		if name != "" {
			add(name)
		}
		if len(groups) >= 64 {
			break
		}
	}
	return groups
}
