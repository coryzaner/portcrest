package policy

import (
	"regexp"
	"strings"
	"time"
)

const Precedence = "Explicit deny wins, then an exception that allows access, then a group rule, then the default. A scan still runs for an exception unless an administrator marks that drive scan exempt."

type StorageLevel string

const (
	LevelBlock StorageLevel = "block"
	LevelRead  StorageLevel = "read"
	LevelWrite StorageLevel = "write"
	LevelAudit StorageLevel = "audit"
)

type StorageDecision struct {
	Access      StorageLevel `json:"access"`
	Tier        string       `json:"tier"`
	Reason      string       `json:"reason"`
	ExceptionID string       `json:"exceptionId"`
	Scan        string       `json:"scan"`
}

type AccessUser struct {
	UPN        string   `json:"upn"`
	SID        string   `json:"sid"`
	Name       string   `json:"name"`
	Logon      string   `json:"logon"`
	ObjectID   string   `json:"objectId"`
	GroupIDs   []string `json:"groupIds"`
	Locked     bool     `json:"locked"`
	Unresolved bool     `json:"unresolved"`
	RiskLevel  string   `json:"riskLevel"`
}

type AccessDevice struct {
	VendorID  string `json:"vendorId"`
	ProductID string `json:"productId"`
	Serial    string `json:"serial"`
}

type AccessComputer struct {
	EndpointID  string   `json:"endpointId"`
	Hostname    string   `json:"hostname"`
	Compliance  string   `json:"compliance"`
	GroupIDs    []string `json:"groupIds,omitempty"`
	IPAddresses []string `json:"ipAddresses,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func DecideStorage(doc Document, user *AccessUser, device AccessDevice, computer AccessComputer, grants []Grant, now time.Time) StorageDecision {
	person, ok := usable(user)
	if !ok {
		return nobody()
	}
	if person.Unresolved {
		return StorageDecision{Access: LevelBlock, Tier: "unresolved", Reason: "unresolved user", Scan: "skip"}
	}
	var live []Exception
	for _, item := range doc.Exceptions {
		if exceptionActive(item, now) {
			live = append(live, item)
		}
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "user" && item.Access == "deny" && userMatches(item, person)
	}); found {
		return denied(item)
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "device" && item.Access == "deny" && deviceMatches(item, device) && limitedTo(item, person)
	}); found {
		return denied(item)
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "computer" && item.Access == "deny" && computerMatches(item, computer)
	}); found {
		return denied(item)
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "user" && item.Access != "deny" && userMatches(item, person)
	}); found {
		return allowed(item)
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "device" && item.Access != "deny" && deviceMatches(item, device) && limitedTo(item, person)
	}); found {
		return allowed(item)
	}
	if item, found := findException(live, func(item Exception) bool {
		return item.Kind == "computer" && item.Access != "deny" && computerMatches(item, computer)
	}); found {
		return allowed(item)
	}
	if grant, found := matchingGrant(grants, person, device, now); found {
		access := LevelWrite
		if grant.Access == "read" {
			access = LevelRead
		}
		return StorageDecision{Access: access, Tier: "exception", Reason: "temporary access", ExceptionID: grant.ID, Scan: "enforce"}
	}
	best := ""
	for _, group := range doc.Storage.Groups {
		matched := false
		for _, id := range person.GroupIDs {
			if id == group.GroupID {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if group.Access == "write" {
			best = "write"
		} else if group.Access == "read" && best != "write" {
			best = "read"
		}
	}
	if best != "" {
		return StorageDecision{Access: StorageLevel(best), Tier: "group", Reason: "group rule", Scan: "enforce"}
	}
	return fallback(doc.Storage.DefaultAccess)
}

func CombineStorage(decisions []StorageDecision) StorageDecision {
	if len(decisions) == 0 {
		return nobody()
	}
	rank := map[StorageLevel]int{LevelBlock: 0, LevelAudit: 1, LevelRead: 2, LevelWrite: 3}
	chosen := decisions[0]
	for _, candidate := range decisions[1:] {
		if rank[candidate.Access] < rank[chosen.Access] {
			chosen = candidate
		}
	}
	if chosen.Access == LevelBlock {
		chosen.Scan = "skip"
		return chosen
	}
	scan := "skip"
	for _, item := range decisions {
		if item.Access == LevelBlock {
			continue
		}
		if item.Scan == "enforce" {
			scan = "enforce"
			break
		}
		if item.Scan == "learn" {
			scan = "learn"
		}
	}
	chosen.Scan = scan
	return chosen
}

func ActiveSessions(users []AccessUser) []AccessUser {
	var out []AccessUser
	for i := range users {
		if person, ok := usable(&users[i]); ok {
			out = append(out, person)
		}
	}
	return out
}

type MachinePlan struct {
	Open      bool
	ReadOnly  bool
	Baseline  string
	Instances []Exception
}

// MachinePlanFor is the machine-wide storage posture. The strictest signed-in session wins.
// A drive exception is installed only when every restricted session allows that drive.
func MachinePlanFor(doc Document, users []AccessUser, computer AccessComputer, grants []Grant, now time.Time) MachinePlan {
	active := ActiveSessions(users)
	if len(active) == 0 {
		return MachinePlan{Baseline: "block"}
	}
	blank := AccessDevice{}
	baselines := make([]StorageDecision, 0, len(active))
	anyDeny := false
	allOpen := true
	var sets []map[string]Exception
	for _, user := range active {
		person := user
		base := DecideStorage(doc, &person, blank, computer, grants, now)
		baselines = append(baselines, base)
		if base.Tier == "deny" {
			anyDeny = true
		}
		if base.Access == LevelBlock {
			allOpen = false
			sets = append(sets, deviceAllows(doc, person, computer, grants, now))
		}
	}
	combined := CombineStorage(baselines)
	plan := MachinePlan{Baseline: string(combined.Access), ReadOnly: combined.Access == LevelRead || combined.Access == LevelAudit}
	if anyDeny || combined.Access == LevelBlock && len(sets) == 0 {
		return plan
	}
	if allOpen {
		plan.Open = combined.Access != LevelBlock
		return plan
	}
	plan.Instances = intersect(sets)
	return plan
}

func deviceAllows(doc Document, user AccessUser, computer AccessComputer, grants []Grant, now time.Time) map[string]Exception {
	out := map[string]Exception{}
	for _, item := range doc.Exceptions {
		if !exceptionActive(item, now) || item.Kind != "device" || item.Access == "deny" {
			continue
		}
		if !deviceMatches(item, AccessDevice{VendorID: item.VendorID, ProductID: item.ProductID, Serial: item.Serial}) || !limitedTo(item, user) {
			continue
		}
		decision := DecideStorage(doc, &user, AccessDevice{VendorID: item.VendorID, ProductID: item.ProductID, Serial: item.Serial}, computer, grants, now)
		if decision.Access == LevelBlock {
			continue
		}
		out[instanceKey(item)] = item
	}
	for _, grant := range grants {
		if !grantActive(grant, now) {
			continue
		}
		vendor, vendorOK := canonicalID(grant.VendorID)
		product, productOK := canonicalID(grant.ProductID)
		serial := strings.TrimSpace(grant.Serial)
		if !vendorOK || !productOK || vendor == "" || product == "" || !serialPattern.MatchString(serial) {
			continue
		}
		item := Exception{ID: grant.ID, Kind: "device", Access: "allow", VendorID: vendor, ProductID: product, Serial: serial, UPN: grant.SubjectUPN, SID: grant.SubjectSID}
		if grant.Access == "read" {
			item.Access = "read"
		}
		decision := DecideStorage(doc, &user, AccessDevice{VendorID: vendor, ProductID: product, Serial: serial}, computer, grants, now)
		if decision.ExceptionID == grant.ID && decision.Access != LevelBlock {
			out[instanceKey(item)] = item
		}
	}
	return out
}

func intersect(sets []map[string]Exception) []Exception {
	if len(sets) == 0 {
		return nil
	}
	var out []Exception
	for key, item := range sets[0] {
		ok := true
		for _, set := range sets[1:] {
			if _, found := set[key]; !found {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, item)
		}
	}
	return out
}

func instanceKey(item Exception) string {
	vendor, _ := canonicalID(item.VendorID)
	product, _ := canonicalID(item.ProductID)
	return vendor + "|" + product + "|" + strings.TrimSpace(item.Serial)
}

func nobody() StorageDecision {
	return StorageDecision{Access: LevelBlock, Tier: "nobody", Reason: "no signed-in user", Scan: "skip"}
}

func denied(item Exception) StorageDecision {
	return StorageDecision{Access: LevelBlock, Tier: "deny", Reason: "explicit deny", ExceptionID: item.ID, Scan: "skip"}
}

func allowed(item Exception) StorageDecision {
	access := LevelWrite
	if item.Access == "read" {
		access = LevelRead
	}
	reason := "computer exception"
	if item.Kind == "user" {
		reason = "user exception"
	} else if item.Kind == "device" {
		reason = "device exception"
	}
	scan := "enforce"
	if item.Kind == "device" && item.ScanExempt {
		scan = "skip"
	}
	return StorageDecision{Access: access, Tier: "exception", Reason: reason, ExceptionID: item.ID, Scan: scan}
}

func fallback(access string) StorageDecision {
	switch access {
	case "write":
		return StorageDecision{Access: LevelWrite, Tier: "default", Reason: "default", Scan: "enforce"}
	case "read":
		return StorageDecision{Access: LevelRead, Tier: "default", Reason: "default", Scan: "enforce"}
	case "audit":
		return StorageDecision{Access: LevelAudit, Tier: "default", Reason: "default", Scan: "learn"}
	default:
		return StorageDecision{Access: LevelBlock, Tier: "default", Reason: "default", Scan: "skip"}
	}
}

func usable(user *AccessUser) (AccessUser, bool) {
	if user == nil || user.Locked {
		return AccessUser{}, false
	}
	person := AccessUser{
		UPN: strings.TrimSpace(user.UPN), SID: strings.TrimSpace(user.SID), Name: strings.TrimSpace(user.Name),
		Logon: strings.TrimSpace(user.Logon), ObjectID: strings.TrimSpace(user.ObjectID), GroupIDs: user.GroupIDs,
		Unresolved: user.Unresolved, RiskLevel: strings.ToLower(strings.TrimSpace(user.RiskLevel)),
	}
	if person.Unresolved {
		person.GroupIDs = nil
		if person.UPN == "" && person.SID == "" && person.Name == "" && person.Logon == "" {
			return AccessUser{}, false
		}
		return person, true
	}
	if person.UPN == "" && person.SID == "" {
		return AccessUser{}, false
	}
	return person, true
}

func exceptionActive(item Exception, now time.Time) bool {
	if strings.TrimSpace(item.ExpiresAt) == "" {
		return true
	}
	exp, err := parseTime(item.ExpiresAt)
	return err == nil && exp.After(now)
}

func grantActive(grant Grant, now time.Time) bool {
	exp, err := parseTime(grant.ExpiresAt)
	return err == nil && exp.After(now)
}

func parseTime(value string) (time.Time, error) {
	exp, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		exp, err = time.Parse(time.RFC3339, value)
	}
	return exp, err
}

func userMatches(item Exception, user AccessUser) bool {
	upn := strings.ToLower(strings.TrimSpace(item.UPN))
	sid := strings.ToLower(strings.TrimSpace(item.SID))
	if upn == "" && sid == "" {
		return false
	}
	if upn != "" && upn == strings.ToLower(user.UPN) {
		return true
	}
	return sid != "" && sid == strings.ToLower(user.SID)
}

func deviceMatches(item Exception, device AccessDevice) bool {
	vendor, vendorOK := canonicalID(item.VendorID)
	product, productOK := canonicalID(item.ProductID)
	deviceVendor, deviceVendorOK := canonicalID(device.VendorID)
	deviceProduct, deviceProductOK := canonicalID(device.ProductID)
	serial := strings.TrimSpace(item.Serial)
	if !vendorOK || !productOK || !deviceVendorOK || !deviceProductOK {
		return false
	}
	if vendor == "" || product == "" || !serialPattern.MatchString(serial) {
		return false
	}
	return vendor == deviceVendor && product == deviceProduct && serial == strings.TrimSpace(device.Serial)
}

func computerMatches(item Exception, computer AccessComputer) bool {
	if item.EndpointID != "" && item.EndpointID == computer.EndpointID {
		return true
	}
	host := strings.ToLower(strings.TrimSpace(item.Hostname))
	current := strings.ToLower(strings.TrimSpace(computer.Hostname))
	return host != "" && current != "" && host == current
}

func limitedTo(item Exception, user AccessUser) bool {
	if len(item.LimitGroupIDs) == 0 && len(item.LimitUsers) == 0 {
		return true
	}
	upn := strings.ToLower(user.UPN)
	sid := strings.ToLower(user.SID)
	for _, value := range item.LimitUsers {
		text := strings.ToLower(strings.TrimSpace(value))
		if text != "" && (text == upn || (sid != "" && text == sid)) {
			return true
		}
	}
	for _, id := range item.LimitGroupIDs {
		for _, have := range user.GroupIDs {
			if id == have {
				return true
			}
		}
	}
	return false
}

func matchingGrant(grants []Grant, user AccessUser, device AccessDevice, now time.Time) (Grant, bool) {
	for _, grant := range grants {
		if !grantActive(grant, now) {
			continue
		}
		upn := strings.ToLower(strings.TrimSpace(grant.SubjectUPN))
		sid := strings.ToLower(strings.TrimSpace(grant.SubjectSID))
		breakGlass := grant.BreakGlass
		if !breakGlass && upn == "" && sid == "" {
			continue
		}
		same := breakGlass || (upn != "" && upn == strings.ToLower(user.UPN)) || (sid != "" && sid == strings.ToLower(user.SID))
		if !same {
			continue
		}
		vendor, vendorOK := canonicalID(grant.VendorID)
		product, productOK := canonicalID(grant.ProductID)
		serial := strings.TrimSpace(grant.Serial)
		scoped := (vendorOK && vendor != "") || (productOK && product != "") || serial != ""
		if !scoped {
			return grant, true
		}
		if !vendorOK || !productOK || vendor == "" || product == "" || !serialPattern.MatchString(serial) {
			continue
		}
		deviceVendor, _ := canonicalID(device.VendorID)
		deviceProduct, _ := canonicalID(device.ProductID)
		if vendor == deviceVendor && product == deviceProduct && serial == strings.TrimSpace(device.Serial) {
			return grant, true
		}
	}
	return Grant{}, false
}

func findException(items []Exception, match func(Exception) bool) (Exception, bool) {
	for _, item := range items {
		if match(item) {
			return item, true
		}
	}
	return Exception{}, false
}
