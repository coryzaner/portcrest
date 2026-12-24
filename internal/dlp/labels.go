package dlp

import (
	"regexp"
	"strings"
)

type Label struct {
	GUID    string
	Name    string
	Enabled bool
}

var (
	labelNameXML = regexp.MustCompile(`(?i)name="MSIP_Label_([0-9a-fA-F-]{36})_Name"[^>]*>[\s\S]{0,200}?<(?:vt:)?lpwstr>([^<]{1,120})</`)
	labelOnXML   = regexp.MustCompile(`(?i)name="MSIP_Label_([0-9a-fA-F-]{36})_Enabled"[^>]*>[\s\S]{0,200}?<(?:vt:)?lpwstr>\s*(true|false|1|0)\s*</`)
	labelNamePDF = regexp.MustCompile(`(?i)MSIP_Label_([0-9a-fA-F-]{36})_Name\s*\(([^)\r\n]{1,120})\)`)
	labelNameTag = regexp.MustCompile(`(?i)MSIP_Label_([0-9a-fA-F-]{36})_Name(?:>|[^>]{0,40}>)([^<]{1,120})</`)
	labelOnPDF   = regexp.MustCompile(`(?i)MSIP_Label_([0-9a-fA-F-]{36})_Enabled[^A-Za-z0-9]{0,80}(true|false|1|0)`)
)

// ParseLabels reads Purview sensitivity labels from Office custom.xml or PDF metadata.
func ParseLabels(raw []byte) []Label {
	text := string(raw)
	found := map[string]*Label{}
	take := func(guid, name string) {
		guid = strings.ToLower(guid)
		name = strings.Trim(strings.TrimSpace(name), `"'`)
		if guid == "" || name == "" {
			return
		}
		item := found[guid]
		if item == nil {
			item = &Label{GUID: guid, Enabled: true}
			found[guid] = item
		}
		item.Name = name
	}
	seenXML := map[string]bool{}
	for _, match := range labelNameXML.FindAllStringSubmatch(text, 20) {
		take(match[1], match[2])
		seenXML[strings.ToLower(match[1])] = true
	}
	for _, match := range labelNamePDF.FindAllStringSubmatch(text, 20) {
		if seenXML[strings.ToLower(match[1])] {
			continue
		}
		take(match[1], match[2])
	}
	for _, match := range labelNameTag.FindAllStringSubmatch(text, 20) {
		if seenXML[strings.ToLower(match[1])] {
			continue
		}
		name := strings.TrimSpace(match[2])
		if name == "" || strings.Contains(name, "lpwstr") {
			continue
		}
		take(match[1], name)
	}
	for _, match := range append(labelOnXML.FindAllStringSubmatch(text, 20), labelOnPDF.FindAllStringSubmatch(text, 20)...) {
		guid := strings.ToLower(match[1])
		item := found[guid]
		if item == nil {
			item = &Label{GUID: guid, Enabled: true}
			found[guid] = item
		}
		item.Enabled = match[2] == "true" || match[2] == "1"
	}
	var out []Label
	for _, item := range found {
		if item.Name == "" {
			continue
		}
		out = append(out, *item)
	}
	return out
}
