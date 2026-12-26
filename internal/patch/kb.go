package patch

import "strings"

func NormalizeKB(value string) string {
	text := strings.ToUpper(strings.TrimSpace(value))
	if text == "" {
		return ""
	}
	if !strings.HasPrefix(text, "KB") {
		text = "KB" + text
	}
	return text
}

func FilterOSUpdates(updates []OSUpdate, kbs []string) []OSUpdate {
	wanted := map[string]bool{}
	for _, kb := range kbs {
		if clean := NormalizeKB(kb); clean != "" {
			wanted[clean] = true
		}
	}
	if len(wanted) == 0 {
		return append([]OSUpdate{}, updates...)
	}
	var out []OSUpdate
	for _, update := range updates {
		kb := NormalizeKB(update.KB)
		if kb == "" {
			kb = NormalizeKB(kbFromTitleSafe(update.Title))
		}
		if wanted[kb] {
			out = append(out, update)
		}
	}
	return out
}

func kbFromTitleSafe(title string) string {
	upper := strings.ToUpper(title)
	idx := strings.Index(upper, "KB")
	if idx < 0 {
		return ""
	}
	end := idx + 2
	for end < len(upper) && upper[end] >= '0' && upper[end] <= '9' {
		end++
	}
	return upper[idx:end]
}
