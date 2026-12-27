package policy

import "strings"

const maxGlobPattern = 128
const maxGlobValue = 256

func GlobMatch(pattern, value string) bool {
	pat := strings.ToLower(clipRunes(pattern, maxGlobPattern))
	text := strings.ToLower(clipRunes(value, maxGlobValue))
	if pat == "" {
		return false
	}
	return matchGlob(pat, text)
}

func AnyGlobMatch(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if GlobMatch(pattern, value) {
			return true
		}
	}
	return false
}

func clipRunes(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

func matchGlob(pattern, value string) bool {
	pi, vi, star, mark := 0, 0, -1, 0
	for vi < len(value) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == value[vi]) {
			pi++
			vi++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			mark = vi
			pi++
			continue
		}
		if star >= 0 {
			pi = star + 1
			mark++
			vi = mark
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
