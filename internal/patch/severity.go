package patch

import "strings"

func mapSeverity(code int, title string) string {
	switch code {
	case 4:
		return "Critical"
	case 3:
		return "Important"
	case 2:
		return "Moderate"
	case 1:
		return "Low"
	}
	lower := strings.ToLower(title)
	if strings.Contains(lower, "critical") {
		return "Critical"
	}
	if strings.Contains(lower, "important") || strings.Contains(lower, "security") {
		return "Important"
	}
	return "Unknown"
}
