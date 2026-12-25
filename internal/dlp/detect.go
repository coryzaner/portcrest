package dlp

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

var (
	cardGrouped = regexp.MustCompile(`\b(?:\d{4}[ -]){3}\d{1,7}\b`)
	cardPlain   = regexp.MustCompile(`\b\d{13,19}\b`)
	ssnRe       = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
	emailRe     = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b`)
	pemRe       = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----`)
	awsRe       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	ghRe        = regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,80})\b`)
	passRe      = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*["']?([^\s"']{8,80})`)
	apiRe       = regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|access[_-]?token|bearer)\b\s*[:=]\s*["']?([A-Za-z0-9_\-\.]{20,120})`)
	cardContext = regexp.MustCompile(`(?i)\b(?:card|visa|amex|mastercard|discover|credit|pan)\b`)
)

func detectText(text, path, sum string, rules []Rule) []Finding {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []Finding
	if rule, ok := ruleFor(rules, "credit-card"); ok {
		if count := countCards(text); count > 0 {
			out = append(out, finding(rule, "credit-card", path, sum, "************", count))
		}
	}
	if rule, ok := ruleFor(rules, "ssn"); ok {
		if count := countSSN(text); count > 0 {
			out = append(out, finding(rule, "ssn", path, sum, "***-**-****", count))
		}
	}
	if rule, ok := ruleFor(rules, "email"); ok {
		if count := len(emailRe.FindAllString(text, 50)); count > 0 {
			out = append(out, finding(rule, "email", path, sum, "***@***", count))
		}
	}
	if rule, ok := ruleFor(rules, "private-key"); ok {
		if count := len(pemRe.FindAllString(text, 20)); count > 0 {
			out = append(out, finding(rule, "private-key", path, sum, "-----BEGIN PRIVATE KEY-----", count))
		}
	}
	if rule, ok := ruleFor(rules, "aws-token"); ok {
		if count := len(awsRe.FindAllString(text, 20)); count > 0 {
			out = append(out, finding(rule, "aws-token", path, sum, "AKIA****************", count))
		}
	}
	if rule, ok := ruleFor(rules, "github-token"); ok {
		if count := len(ghRe.FindAllString(text, 20)); count > 0 {
			out = append(out, finding(rule, "github-token", path, sum, "ghp_****", count))
		}
	}
	if rule, ok := ruleFor(rules, "api-token"); ok {
		if count := countAPI(text); count > 0 {
			out = append(out, finding(rule, "api-token", path, sum, "****", count))
		}
	}
	if rule, ok := ruleFor(rules, "password"); ok {
		if count := countPasswords(text); count > 0 {
			out = append(out, finding(rule, "password", path, sum, "********", count))
		}
	}
	out = append(out, detectPacks(text, path, sum, rules)...)
	return out
}

func finding(rule Rule, detector, path, sum, masked string, count int) Finding {
	return Finding{Detector: detector, Rule: ruleName(rule), Path: path, SHA256: sum, Masked: masked, Count: count, Action: actionOf(rule)}
}

func ruleFor(rules []Rule, kind string) (Rule, bool) {
	var audit Rule
	found := false
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind != kind {
			continue
		}
		if rule.Action != "audit" {
			return rule, true
		}
		if !found {
			audit = rule
			found = true
		}
	}
	return audit, found
}

func countCards(text string) int {
	seen := map[string]bool{}
	add := func(raw string, grouped bool, index int) {
		digits := onlyDigits(raw)
		if !luhn(digits) || sameDigits(digits) {
			return
		}
		if !grouped && !nearContext(text, index) {
			return
		}
		seen[digits] = true
	}
	for _, match := range cardGrouped.FindAllStringIndex(text, 50) {
		add(text[match[0]:match[1]], true, match[0])
	}
	for _, match := range cardPlain.FindAllStringIndex(text, 50) {
		add(text[match[0]:match[1]], false, match[0])
	}
	return len(seen)
}

func nearContext(text string, index int) bool {
	start := index - 48
	if start < 0 {
		start = 0
	}
	end := index + 48
	if end > len(text) {
		end = len(text)
	}
	return cardContext.MatchString(text[start:end])
}

func countSSN(text string) int {
	count := 0
	for _, match := range ssnRe.FindAllStringSubmatch(text, 50) {
		if validSSN(match[1], match[2], match[3]) {
			count++
		}
	}
	return count
}

func validSSN(area, group, serial string) bool {
	if area == "000" || area == "666" || area[0] == '9' || group == "00" || serial == "0000" {
		return false
	}
	return true
}

func countPasswords(text string) int {
	count := 0
	for _, match := range passRe.FindAllStringSubmatch(text, 20) {
		value := match[1]
		if shannon(value) < 3 || strings.EqualFold(value, "password") || strings.EqualFold(value, "changeme") {
			continue
		}
		count++
	}
	return count
}

func countAPI(text string) int {
	count := 0
	for _, match := range apiRe.FindAllStringSubmatch(text, 20) {
		value := match[1]
		if shannon(value) < 3.5 || awsRe.MatchString(value) || ghRe.MatchString(value) {
			continue
		}
		count++
	}
	return count
}

func luhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 || sameDigits(digits) {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func sameDigits(digits string) bool {
	if digits == "" {
		return true
	}
	for _, r := range digits {
		if r != rune(digits[0]) {
			return false
		}
	}
	return true
}

func onlyDigits(value string) string {
	var b strings.Builder
	for _, r := range value {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func shannon(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range value {
		counts[r]++
		total++
	}
	entropy := 0.0
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func pdfText(raw []byte) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '(' {
			continue
		}
		var lit strings.Builder
		for j := i + 1; j < len(raw) && j < i+400; j++ {
			if raw[j] == '\\' && j+1 < len(raw) {
				j++
				lit.WriteByte(raw[j])
				continue
			}
			if raw[j] == ')' {
				if lit.Len() >= 4 {
					b.WriteString(lit.String())
					b.WriteByte('\n')
				}
				break
			}
			if raw[j] >= 32 && raw[j] < 127 {
				lit.WriteByte(raw[j])
			}
		}
	}
	run := 0
	start := 0
	flush := func(end int) {
		if run >= 12 {
			b.Write(raw[start:end])
			b.WriteByte('\n')
		}
	}
	for i, c := range raw {
		ok := c == '\n' || c == '\t' || (c >= 32 && c < 127)
		if ok {
			if run == 0 {
				start = i
			}
			run++
			continue
		}
		flush(i)
		run = 0
	}
	flush(len(raw))
	return b.String()
}
