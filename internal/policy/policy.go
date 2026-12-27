package policy

import (
	"strings"
	"time"
)

type Action string

const (
	Allow Action = "allow"
	Block Action = "block"
	Audit Action = "audit"
)

type Rule struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	VendorID  string `json:"vendorId"`
	ProductID string `json:"productId"`
	Serial    string `json:"serial"`
	Class     string `json:"class"`
	Comment   string `json:"comment"`
	Match     string `json:"match,omitempty"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

type Removable struct {
	BlockExecution     bool   `json:"blockExecution"`
	ReadOnly           bool   `json:"readOnly"`
	RequireEncryption  bool   `json:"requireEncryption"`
	EncryptionUnknown  string `json:"encryptionUnknown"`
	UnencryptedAction  string `json:"unencryptedAction,omitempty"`
}

type Channels struct {
	Printer    string `json:"printer"`
	Wifi       string `json:"wifi"`
	Bluetooth  string `json:"bluetooth"`
	Camera     string `json:"camera"`
	MTP        string `json:"mtp"`
	Keyboard   string `json:"keyboard"`
	USBNetwork string `json:"usbNetwork"`
	Vendor     string `json:"vendor"`
	Serial     string `json:"serial"`
	ADB        string `json:"adb"`
}

type StorageGroup struct {
	ID      string `json:"id"`
	GroupID string `json:"groupId"`
	Access  string `json:"access"`
}

type StoragePolicy struct {
	DefaultAccess string         `json:"defaultAccess"`
	Groups        []StorageGroup `json:"groups"`
}

type Exception struct {
	ID               string   `json:"id"`
	Kind             string   `json:"kind"`
	Access           string   `json:"access"`
	UPN              string   `json:"upn"`
	SID              string   `json:"sid"`
	VendorID         string   `json:"vendorId"`
	ProductID        string   `json:"productId"`
	Serial           string   `json:"serial"`
	LimitGroupIDs    []string `json:"limitGroupIds"`
	LimitUsers       []string `json:"limitUsers"`
	EndpointID       string   `json:"endpointId"`
	Hostname         string   `json:"hostname"`
	ScanExempt       bool     `json:"scanExempt"`
	Owner            string   `json:"owner"`
	Reason           string   `json:"reason"`
	ExpiresAt        string   `json:"expiresAt"`
	CreatedAt        string   `json:"createdAt"`
	ExpiryNoted      bool     `json:"expiryNoted"`
	EncryptionExempt bool     `json:"encryptionExempt"`
}

type ScanSettings struct {
	MaxSignatureAgeHours int    `json:"maxSignatureAgeHours"`
	YaraEnabled          bool   `json:"yaraEnabled"`
	YaraRules            string `json:"yaraRules"`
	ForceBeforeMount     bool   `json:"forceBeforeMount,omitempty"`
}

// ScanException is an audited bypass of the pre-mount scan. It is never applied silently.
type ScanException struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Serial      string `json:"serial,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	PathPattern string `json:"pathPattern,omitempty"`
	UPN         string `json:"upn,omitempty"`
	GroupID     string `json:"groupId,omitempty"`
	Owner       string `json:"owner"`
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
}

type DlpRule struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Enabled   bool   `json:"enabled"`
	Action    string `json:"action"`
	LabelName string `json:"labelName,omitempty"`
	LabelGUID string `json:"labelGuid,omitempty"`
	Name      string `json:"name,omitempty"`
}

type DlpSettings struct {
	Enabled             bool      `json:"enabled"`
	Rules               []DlpRule `json:"rules"`
	EncryptedContainers string    `json:"encryptedContainers,omitempty"`
	SecretsPack         bool      `json:"secretsPack,omitempty"`
	PiiPack             bool      `json:"piiPack,omitempty"`
	MaxFileBytes        int       `json:"maxFileBytes,omitempty"`
}

type ForensicsSettings struct {
	Enabled        bool  `json:"enabled"`
	ShadowCopy     bool  `json:"shadowCopy"`
	MaxFileBytes   int64 `json:"maxFileBytes"`
	RetentionFiles int   `json:"retentionFiles"`
	RetentionBytes int64 `json:"retentionBytes"`
}

type USB struct {
	DefaultAction string `json:"defaultAction"`
	Rules         []Rule `json:"rules"`
}

type RiskPolicy struct {
	Enabled                 bool   `json:"enabled"`
	BlockUserRiskAt         string `json:"blockUserRiskAt"`
	BlockNoncompliantDevice bool   `json:"blockNoncompliantDevice"`
	UnknownRisk             string `json:"unknownRisk"`
}

type Document struct {
	USB            USB             `json:"usb"`
	Removable      Removable       `json:"removable"`
	Channels       Channels        `json:"channels"`
	Storage        StoragePolicy   `json:"storage"`
	Exceptions     []Exception     `json:"exceptions"`
	Scan           ScanSettings    `json:"scan"`
	ScanExceptions []ScanException `json:"scanExceptions,omitempty"`
	DLP            DlpSettings     `json:"dlp,omitempty"`
	Risk           RiskPolicy        `json:"risk"`
	Inspect        InspectSettings   `json:"inspect,omitempty"`
	Compound       CompoundPolicy    `json:"compound,omitempty"`
	Forensics      ForensicsSettings `json:"forensics,omitempty"`
	DynamicRules   []DynamicRule     `json:"dynamicRules,omitempty"`
}

type InspectSettings struct {
	MagicBytes         string   `json:"magicBytes"`
	Authenticode       string   `json:"authenticode"`
	TrustedPublishers  []string `json:"trustedPublishers"`
}

type Device struct {
	VendorID  string `json:"vendorId"`
	ProductID string `json:"productId"`
	Serial    string `json:"serial"`
	Class     string `json:"class"`
	Name      string `json:"name"`
	Encrypted *bool  `json:"encrypted"`
	Baseline  bool   `json:"baseline"`
}

type Decision struct {
	Action   Action `json:"action"`
	RuleID   string `json:"ruleId"`
	ReadOnly bool   `json:"readOnly"`
	NoExec   bool   `json:"noExec"`
	Reason   string `json:"reason"`
	RuleName string `json:"ruleName,omitempty"`
}

type Grant struct {
	ID         string `json:"id"`
	VendorID   string `json:"vendorId"`
	ProductID  string `json:"productId"`
	Serial     string `json:"serial"`
	Class      string `json:"class"`
	ExpiresAt  string `json:"expiresAt"`
	SubjectUPN string `json:"subjectUpn"`
	SubjectSID string `json:"subjectSid"`
	Access     string `json:"access"`
	Token      string `json:"token,omitempty"`
	BreakGlass bool   `json:"breakGlass,omitempty"`
}

func Evaluate(doc Document, input Device) Decision {
	return EvaluateWith(doc, input, CompoundContext{})
}

func EvaluateWith(doc Document, input Device, ctx CompoundContext) Decision {
	device := normDevice(input)
	dynCtx := DynamicContext{Hostname: ctx.Endpoint.Hostname, GroupIDs: ctx.Groups, IPAddresses: ctx.Endpoint.IPAddresses, Tags: ctx.Endpoint.Tags}
	if ctx.User != nil {
		dynCtx.User = firstText(ctx.User.UPN, ctx.User.Name)
		if len(ctx.User.GroupIDs) > 0 {
			dynCtx.GroupIDs = ctx.User.GroupIDs
		}
	}
	dynamic, dynamicOK := EvaluateDynamicRules(doc.DynamicRules, device, dynCtx)
	removable := doc.Removable
	var best int
	var matched []struct {
		rule  Rule
		index int
	}
	started := false
	for index, rule := range doc.USB.Rules {
		score, ok := scoreRule(rule, device)
		if !ok {
			continue
		}
		if !started || score > best {
			best = score
			started = true
			matched = matched[:0]
			matched = append(matched, struct {
				rule  Rule
				index int
			}{rule, index})
		} else if score == best {
			matched = append(matched, struct {
				rule  Rule
				index int
			}{rule, index})
		}
	}
	var decision Decision
	if len(matched) > 0 {
		rank := map[Action]int{Block: 3, Audit: 2, Allow: 1}
		chosen := matched[0]
		for _, candidate := range matched[1:] {
			left := rank[normAction(candidate.rule.Action)]
			right := rank[normAction(chosen.rule.Action)]
			if left > right || (left == right && candidate.index < chosen.index) {
				chosen = candidate
			}
		}
		action := normAction(chosen.rule.Action)
		decision = Decision{Action: action, RuleID: chosen.rule.ID, RuleName: chosen.rule.Comment, Reason: "usb rule"}
		if chosen.rule.ReadOnly && (action == Allow || action == Audit) {
			decision.ReadOnly = true
		}
	} else if device.Class == "storage" {
		action := doc.USB.DefaultAction
		if action == "" {
			action = "block"
		}
		decision = Decision{Action: normAction(action), Reason: "default for removable storage"}
	} else if device.Class == "keyboard" && device.Baseline {
		decision = Decision{Action: Allow, Reason: "confirmed console keyboard"}
	} else if device.Class == "keyboard" {
		action := doc.Channels.Keyboard
		if action == "" {
			action = "block"
		}
		decision = Decision{Action: normAction(action), Reason: "keyboard policy"}
	} else if channel, ok := channelDefault(doc.Channels, device.Class); ok {
		decision = Decision{Action: channel, Reason: "channel policy"}
	} else {
		decision = Decision{Action: Allow, Reason: "default allow"}
	}
	staticBlock := decision.Action == Block && decision.RuleID != ""
	if dynamicOK && !staticBlock {
		decision = dynamic
	}
	if compound, ok := EvaluateCompound(doc.Compound, device, ctx); ok {
		decision = compound
	}
	return withRemovable(removable, device, decision)
}

func ApplyGrant(decision Decision, grants []Grant, device Device, now time.Time) Decision {
	current := normDevice(device)
	var grant *Grant
	for i := range grants {
		item := &grants[i]
		exp, err := time.Parse(time.RFC3339Nano, item.ExpiresAt)
		if err != nil {
			exp, err = time.Parse(time.RFC3339, item.ExpiresAt)
		}
		if err != nil || !exp.After(now) {
			continue
		}
		vendor, vendorOK := canonicalID(item.VendorID)
		product, productOK := canonicalID(item.ProductID)
		if !vendorOK || !productOK {
			continue
		}
		if vendor != "" && vendor != current.VendorID {
			continue
		}
		if product != "" && product != current.ProductID {
			continue
		}
		if strings.TrimSpace(item.Serial) != "" && strings.TrimSpace(item.Serial) != current.Serial {
			continue
		}
		if class := strings.ToLower(strings.TrimSpace(item.Class)); class != "" && class != current.Class {
			continue
		}
		if vendor == "" && product == "" && strings.TrimSpace(item.Serial) == "" && strings.TrimSpace(item.Class) == "" {
			continue
		}
		grant = item
		break
	}
	if grant == nil {
		return decision
	}
	if decision.Action != Block && !decision.ReadOnly {
		return decision
	}
	action := decision.Action
	if action == Block {
		action = Allow
	}
	return Decision{Action: action, RuleID: grant.ID, ReadOnly: false, NoExec: decision.NoExec, Reason: "temporary access"}
}

func withRemovable(removable Removable, device Device, decision Decision) Decision {
	if device.Class != "storage" {
		return decision
	}
	if decision.Action != Allow && decision.Action != Audit {
		if removable.BlockExecution {
			decision.NoExec = true
		}
		return decision
	}
	if removable.RequireEncryption {
		if device.Encrypted != nil && !*device.Encrypted {
			if strings.EqualFold(removable.UnencryptedAction, "readOnly") {
				decision.ReadOnly = true
				decision.Reason = "encryption required; write denied"
			} else {
				return Decision{Action: Block, RuleID: decision.RuleID, NoExec: removable.BlockExecution, Reason: "encryption required"}
			}
		}
		if device.Encrypted == nil {
			if strings.EqualFold(removable.EncryptionUnknown, "block") {
				return Decision{Action: Block, RuleID: decision.RuleID, NoExec: removable.BlockExecution, Reason: "encryption required"}
			}
			decision.ReadOnly = true
			decision.Reason = "encryption unknown; write denied"
		}
	}
	if removable.ReadOnly {
		decision.ReadOnly = true
	}
	if removable.BlockExecution {
		decision.NoExec = true
	}
	return decision
}

func normDevice(device Device) Device {
	vendor, vendorOK := canonicalID(device.VendorID)
	product, productOK := canonicalID(device.ProductID)
	if !vendorOK {
		vendor = ""
	}
	if !productOK {
		product = ""
	}
	class := strings.ToLower(strings.TrimSpace(device.Class))
	if class == "" {
		class = "other"
	}
	device.VendorID = vendor
	device.ProductID = product
	device.Serial = strings.TrimSpace(device.Serial)
	device.Class = class
	return device
}

func scoreRule(rule Rule, device Device) (int, bool) {
	vendor, vendorOK := canonicalID(rule.VendorID)
	product, productOK := canonicalID(rule.ProductID)
	if !vendorOK || !productOK {
		return 0, false
	}
	serial := strings.TrimSpace(rule.Serial)
	class := strings.ToLower(strings.TrimSpace(rule.Class))
	if vendor == "" && product == "" && serial == "" && class == "" {
		return 0, false
	}
	score := 0
	if vendor != "" {
		if vendor != device.VendorID {
			return 0, false
		}
		score += 2
	}
	if product != "" {
		if product != device.ProductID {
			return 0, false
		}
		score += 4
	}
	if serial != "" {
		if strings.EqualFold(rule.Match, "prefix") {
			if !strings.HasPrefix(device.Serial, serial) {
				return 0, false
			}
			score += 8
		} else {
			if serial != device.Serial {
				return 0, false
			}
			score += 9
		}
	}
	if class != "" {
		if class != device.Class {
			return 0, false
		}
		score++
	}
	return score, true
}

func channelDefault(ch Channels, class string) (Action, bool) {
	switch class {
	case "printer":
		return normAction(or(ch.Printer, "allow")), true
	case "wifi":
		return normAction(or(ch.Wifi, "allow")), true
	case "bluetooth":
		return normAction(or(ch.Bluetooth, "allow")), true
	case "camera":
		return normAction(or(ch.Camera, "allow")), true
	case "mtp", "ptp":
		return normAction(or(ch.MTP, "block")), true
	case "usbnetwork":
		return normAction(or(ch.USBNetwork, "block")), true
	case "vendor":
		return normAction(or(ch.Vendor, "audit")), true
	case "serial":
		return normAction(or(ch.Serial, "audit")), true
	case "adb":
		return normAction(or(ch.ADB, "block")), true
	default:
		return "", false
	}
}

func or(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func normAction(value string) Action {
	switch Action(strings.ToLower(strings.TrimSpace(value))) {
	case Allow:
		return Allow
	case Audit:
		return Audit
	default:
		return Block
	}
}

func canonicalID(value string) (string, bool) {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	if s == "" {
		return "", true
	}
	if len(s) > 4 {
		return "", false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	for len(s) < 4 {
		s = "0" + s
	}
	return s, true
}
