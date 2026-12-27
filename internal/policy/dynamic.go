package policy

import "strings"

type DynamicRule struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Priority         int      `json:"priority"`
	Action           string   `json:"action"`
	Enabled          *bool    `json:"enabled,omitempty"`
	DeviceType       string   `json:"deviceType"`
	NamePattern      string   `json:"namePattern"`
	VendorPattern    string   `json:"vendorPattern"`
	ProductPattern   string   `json:"productPattern"`
	SerialPattern    string   `json:"serialPattern"`
	UserPatterns     []string `json:"userPatterns"`
	GroupIDs         []string `json:"groupIds"`
	HostnamePatterns []string `json:"hostnamePatterns"`
	IPCidrs          []string `json:"ipCidrs"`
	Tags             []string `json:"tags"`
}

type DynamicContext struct {
	Hostname    string
	IPAddresses []string
	Tags        []string
	User        string
	GroupIDs    []string
}

func EvaluateDynamicRules(rules []DynamicRule, device Device, ctx DynamicContext) (Decision, bool) {
	matched := make([]DynamicRule, 0)
	for _, rule := range rules {
		if rule.Enabled != nil && !*rule.Enabled {
			continue
		}
		if dynamicRuleMatches(rule, device, ctx) {
			matched = append(matched, rule)
		}
	}
	if len(matched) == 0 {
		return Decision{}, false
	}
	denies := make([]DynamicRule, 0)
	for _, rule := range matched {
		if strings.EqualFold(rule.Action, "block") {
			denies = append(denies, rule)
		}
	}
	pool := matched
	if len(denies) > 0 {
		pool = denies
	}
	chosen := pool[0]
	for _, candidate := range pool[1:] {
		if candidate.Priority < chosen.Priority || (candidate.Priority == chosen.Priority && candidate.Name < chosen.Name) || (candidate.Priority == chosen.Priority && candidate.Name == chosen.Name && candidate.ID < chosen.ID) {
			chosen = candidate
		}
	}
	name := chosen.Name
	if name == "" {
		name = "dynamic rule"
	}
	switch strings.ToLower(chosen.Action) {
	case "block":
		return Decision{Action: Block, RuleID: chosen.ID, RuleName: name, Reason: name}, true
	case "read_only":
		return Decision{Action: Allow, RuleID: chosen.ID, RuleName: name, ReadOnly: true, Reason: name}, true
	default:
		return Decision{Action: Allow, RuleID: chosen.ID, RuleName: name, Reason: name}, true
	}
}

func DeviceTypeOf(device Device) string {
	cls := strings.ToLower(strings.TrimSpace(device.Class))
	name := strings.ToLower(strings.TrimSpace(device.Name))
	switch cls {
	case "storage", "volume", "mass_storage", "08":
		return "mass_storage"
	case "bluetooth":
		return "bluetooth"
	case "hid", "keyboard", "mouse":
		return "hid"
	case "audio":
		return "audio"
	case "video", "camera":
		return "video"
	case "network", "wifi", "usbnetwork", "usb_network":
		return "network"
	case "mtp", "ptp", "mtp_ptp":
		return "mtp_ptp"
	case "printer":
		return "printer"
	case "smartcard", "smart_card":
		return "smartcard"
	case "hub":
		return "hub"
	}
	if strings.Contains(name, "thumb") || strings.Contains(name, "flash") || strings.Contains(name, "storage") {
		return "mass_storage"
	}
	return "any"
}

func dynamicRuleMatches(rule DynamicRule, device Device, ctx DynamicContext) bool {
	want := strings.ToLower(strings.TrimSpace(rule.DeviceType))
	if want != "" && want != "any" && DeviceTypeOf(device) != want {
		return false
	}
	if rule.NamePattern != "" && !GlobMatch(rule.NamePattern, device.Name) {
		return false
	}
	if rule.VendorPattern != "" && !GlobMatch(rule.VendorPattern, device.VendorID) {
		return false
	}
	if rule.ProductPattern != "" && !GlobMatch(rule.ProductPattern, device.ProductID) {
		return false
	}
	if rule.SerialPattern != "" && !GlobMatch(rule.SerialPattern, device.Serial) {
		return false
	}
	if len(rule.UserPatterns) > 0 && !AnyGlobMatch(rule.UserPatterns, ctx.User) {
		return false
	}
	if len(rule.GroupIDs) > 0 && !overlap(rule.GroupIDs, ctx.GroupIDs) {
		return false
	}
	if len(rule.HostnamePatterns) > 0 && !AnyGlobMatch(rule.HostnamePatterns, ctx.Hostname) {
		return false
	}
	if len(rule.IPCidrs) > 0 && !AnyIPInCIDRs(ctx.IPAddresses, rule.IPCidrs) {
		return false
	}
	if len(rule.Tags) > 0 {
		have := map[string]bool{}
		for _, tag := range ctx.Tags {
			have[tag] = true
		}
		for _, tag := range rule.Tags {
			if !have[tag] {
				return false
			}
		}
	}
	return true
}

func overlap(wanted, have []string) bool {
	set := map[string]bool{}
	for _, item := range have {
		set[item] = true
	}
	for _, item := range wanted {
		if set[item] {
			return true
		}
	}
	return false
}
