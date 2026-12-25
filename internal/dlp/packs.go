package dlp

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	gcpRe        = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	azureRe      = regexp.MustCompile(`(?i)\b(?:DefaultEndpointsProtocol=https;AccountName=[a-z0-9]{3,24};AccountKey=[A-Za-z0-9+/=]{40,90}|Endpoint=sb://[a-z0-9\-\.]+\.servicebus\.windows\.net/)`)
	gitlabRe     = regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`)
	slackRe      = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	stripeRe     = regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`)
	jwtRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	dbRe         = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|sqlserver)://[^\s:]+:[^\s@]+@[^\s]+`)
	ibanRe       = regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
	passportRe   = regexp.MustCompile(`\b[0-9]{9}\b`)
	dlRe         = regexp.MustCompile(`\b[A-Z][0-9]{7,12}\b`)
	mrnRe        = regexp.MustCompile(`\b(?:MRN|mrn)[:\s#-]*[A-Z0-9]{5,12}\b`)
	dobRe        = regexp.MustCompile(`\b(?:0[1-9]|1[0-2])[/-](?:0[1-9]|[12][0-9]|3[01])[/-](?:19|20)\d{2}\b`)
	passportCtx  = regexp.MustCompile(`(?i)\b(?:passport|passeport)\b`)
	dlCtx        = regexp.MustCompile(`(?i)\b(?:driver.?s? license|driving licence|dl number)\b`)
	dobCtx       = regexp.MustCompile(`(?i)\b(?:date of birth|dob|born on)\b`)
	mrnCtx       = regexp.MustCompile(`(?i)\b(?:medical record|patient id|mrn)\b`)
)

func detectPacks(text, path, sum string, rules []Rule) []Finding {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []Finding
	add := func(kind, detector, masked string, count int) {
		if count == 0 {
			return
		}
		if rule, ok := ruleFor(rules, kind); ok {
			out = append(out, finding(rule, detector, path, sum, masked, count))
		}
	}
	add("gcp-token", "gcp-token", "AIza****", len(gcpRe.FindAllString(text, 20)))
	add("azure-token", "azure-token", "AccountKey=****", len(azureRe.FindAllString(text, 20)))
	add("gitlab-token", "gitlab-token", "glpat-****", len(gitlabRe.FindAllString(text, 20)))
	add("slack-token", "slack-token", "xox*-****", len(slackRe.FindAllString(text, 20)))
	add("stripe-token", "stripe-token", "sk_live_****", len(stripeRe.FindAllString(text, 20)))
	add("jwt", "jwt", "eyJ****", len(jwtRe.FindAllString(text, 20)))
	add("db-connection", "db-connection", "://****:****@", len(dbRe.FindAllString(text, 20)))
	add("iban", "iban", "****************", countIBAN(text))
	add("passport", "passport", "*********", countNear(text, passportRe, passportCtx))
	add("drivers-license", "drivers-license", "********", countNear(text, dlRe, dlCtx))
	add("mrn", "mrn", "MRN****", countNear(text, mrnRe, mrnCtx)+boolCount(mrnRe.MatchString(text)))
	add("dob", "dob", "**/**/****", countNear(text, dobRe, dobCtx))
	return out
}

func boolCount(ok bool) int {
	if ok {
		return 1
	}
	return 0
}

func countNear(text string, pattern, context *regexp.Regexp) int {
	count := 0
	for _, match := range pattern.FindAllStringIndex(text, 20) {
		if near(text, match[0], context) {
			count++
		}
	}
	return count
}

func near(text string, index int, context *regexp.Regexp) bool {
	start := index - 48
	if start < 0 {
		start = 0
	}
	end := index + 48
	if end > len(text) {
		end = len(text)
	}
	return context.MatchString(text[start:end])
}

func countIBAN(text string) int {
	count := 0
	for _, raw := range ibanRe.FindAllString(strings.ToUpper(text), 20) {
		if validIBAN(raw) {
			count++
		}
	}
	return count
}

func validIBAN(value string) bool {
	compact := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, strings.ToUpper(value))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	var numeric strings.Builder
	for _, r := range rearranged {
		if r >= 'A' && r <= 'Z' {
			numeric.WriteString(itoa(int(r - 'A' + 10)))
			continue
		}
		numeric.WriteRune(r)
	}
	return mod97(numeric.String()) == 1
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}

func mod97(digits string) int {
	rem := 0
	for _, r := range digits {
		if r < '0' || r > '9' {
			return -1
		}
		rem = (rem*10 + int(r-'0')) % 97
	}
	return rem
}
