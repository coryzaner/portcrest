package dlp

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const maxFiles = 200
const maxRead = 2 << 20

type Rule struct {
	ID        string
	Kind      string
	Enabled   bool
	Action    string
	LabelName string
	LabelGUID string
	Name      string
}

// Finding is the only record that leaves the scanner. It never includes a raw secret.
type Finding struct {
	Detector string `json:"detector"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Masked   string `json:"masked"`
	Count    int    `json:"count"`
	Action   string `json:"action"`
	User     string `json:"user,omitempty"`
	Computer string `json:"computer,omitempty"`
}

func (f Finding) JSON() string {
	raw, err := json.Marshal(f)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func InspectPath(path string, rules []Rule) ([]Finding, error) {
	return InspectConfigured(path, rules, "off", "off")
}

func InspectConfigured(path string, rules []Rule, magicBytes, authenticode string) ([]Finding, error) {
	return InspectConfiguredLimit(path, rules, magicBytes, authenticode, maxRead)
}

func InspectConfiguredLimit(path string, rules []Rule, magicBytes, authenticode string, maxBytes int) ([]Finding, error) {
	limit := int64(maxBytes)
	if limit <= 0 {
		limit = maxRead
	}
	if limit > 8<<20 {
		limit = 8 << 20
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	if info.IsDir() {
		return walk(path, rules, magicBytes, authenticode, limit)
	}
	return inspectFile(path, rules, magicBytes, authenticode, limit)
}

func inspectAction(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "audit", "block":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
}

func walk(root string, rules []Rule, magicBytes, authenticode string, limit int64) ([]Finding, error) {
	var out []Finding
	count := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if count >= maxFiles {
			return filepath.SkipAll
		}
		count++
		found, err := inspectFile(path, rules, magicBytes, authenticode, limit)
		if err != nil {
			return err
		}
		out = append(out, found...)
		return nil
	})
	return out, err
}

func inspectFile(path string, rules []Rule, magicBytes, authenticode string, limit int64) ([]Finding, error) {
	sum, err := hashFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := readPrefix(path, limit)
	if err != nil {
		return nil, err
	}
	var out []Finding
	if finding, ok := encryptedFinding(path, raw, sum, rules); ok {
		out = append(out, finding)
	}
	if action := inspectAction(magicBytes); action != "" {
		if kind, spoofed := MagicMismatch(path, raw); spoofed {
			out = append(out, Finding{Detector: "magic-byte", Rule: "extension-spoof", Path: path, SHA256: sum, Masked: kind, Count: 1, Action: action})
		}
	}
	if action := inspectAction(authenticode); action != "" {
		if finding, ok := authenticodeFinding(path); ok {
			finding.Action = action
			out = append(out, finding)
		}
	}
	text, labels := extract(path, raw)
	for _, label := range labels {
		for _, rule := range enabled(rules, "purview-label") {
			if labelMatches(rule, label) {
				out = append(out, Finding{
					Detector: "purview-label", Rule: ruleName(rule), Path: path, SHA256: sum,
					Masked: label.Name, Count: 1, Action: actionOf(rule),
				})
			}
		}
	}
	out = append(out, detectText(text, path, sum, rules)...)
	return out, nil
}

func enabled(rules []Rule, kind string) []Rule {
	var out []Rule
	for _, rule := range rules {
		if rule.Enabled && rule.Kind == kind {
			out = append(out, rule)
		}
	}
	return out
}

func actionOf(rule Rule) string {
	if rule.Action == "audit" {
		return "audit"
	}
	return "block"
}

func ruleName(rule Rule) string {
	if strings.TrimSpace(rule.Name) != "" {
		return rule.Name
	}
	if strings.TrimSpace(rule.LabelName) != "" {
		return rule.LabelName
	}
	return rule.Kind
}

func labelMatches(rule Rule, label Label) bool {
	if !label.Enabled {
		return false
	}
	guid := strings.TrimSpace(rule.LabelGUID)
	name := strings.TrimSpace(rule.LabelName)
	if guid == "" && name == "" {
		return true
	}
	if guid != "" && strings.EqualFold(guid, label.GUID) {
		return true
	}
	if name != "" && strings.EqualFold(name, label.Name) {
		return true
	}
	return false
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func readPrefix(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}

func extract(path string, raw []byte) (string, []Label) {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".docx") || strings.HasSuffix(lower, ".xlsx") || strings.HasSuffix(lower, ".pptx") || looksZip(raw) {
		text, labels := readOffice(path, raw)
		if text != "" || len(labels) > 0 {
			return text, labels
		}
	}
	labels := ParseLabels(raw)
	if strings.HasSuffix(lower, ".pdf") || bytesHas(raw, "%PDF") {
		return pdfText(raw), labels
	}
	if mostlyText(raw) {
		return string(raw), labels
	}
	return pdfText(raw), labels
}

func looksZip(raw []byte) bool {
	return len(raw) > 4 && raw[0] == 'P' && raw[1] == 'K'
}

func readOffice(path string, raw []byte) (string, []Label) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return "", ParseLabels(raw)
	}
	defer reader.Close()
	var text strings.Builder
	var labels []Label
	for _, file := range reader.File {
		name := strings.ToLower(file.Name)
		if file.UncompressedSize64 > maxRead {
			continue
		}
		if name == "docprops/custom.xml" || strings.HasSuffix(name, "custom.xml") {
			body, err := readZip(file)
			if err == nil {
				labels = append(labels, ParseLabels(body)...)
			}
			continue
		}
		if strings.Contains(name, "document.xml") || strings.Contains(name, "sharedstrings.xml") || strings.Contains(name, "slide") && strings.HasSuffix(name, ".xml") {
			body, err := readZip(file)
			if err == nil {
				text.WriteString(stripTags(string(body)))
				text.WriteByte('\n')
			}
		}
	}
	return text.String(), labels
}

func readZip(file *zip.File) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(io.LimitReader(reader, maxRead))
}

func stripTags(value string) string {
	var b strings.Builder
	in := false
	for _, r := range value {
		switch {
		case r == '<':
			in = true
		case r == '>':
			in = false
			b.WriteByte(' ')
		case !in:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func mostlyText(raw []byte) bool {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return false
	}
	printable := 0
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b < 127) {
			printable++
		}
	}
	return printable*100/len(raw) > 85
}

func bytesHas(raw []byte, needle string) bool {
	return strings.Contains(string(raw), needle)
}

func Blocked(findings []Finding) bool {
	for _, item := range findings {
		if item.Action == "block" {
			return true
		}
	}
	return false
}
