package policy

import "strings"

type CompoundRule struct {
	ID               string   `json:"id"`
	Action           string   `json:"action"`
	ReadOnly         bool     `json:"readOnly,omitempty"`
	Priority         int      `json:"priority"`
	Comment          string   `json:"comment,omitempty"`
	Users            []string `json:"users,omitempty"`
	UserSIDs         []string `json:"userSids,omitempty"`
	UserGroupIDs     []string `json:"userGroupIds,omitempty"`
	EndpointIDs      []string `json:"endpointIds,omitempty"`
	EndpointGroupIDs []string `json:"endpointGroupIds,omitempty"`
	Posture          []string `json:"posture,omitempty"`
	VendorID         string   `json:"vendorId,omitempty"`
	ProductID        string   `json:"productId,omitempty"`
	Serial           string   `json:"serial,omitempty"`
	Class            string   `json:"class,omitempty"`
	Match            string   `json:"match,omitempty"`
}

type CompoundPolicy struct {
	Conflict string         `json:"conflict,omitempty"`
	Rules    []CompoundRule `json:"rules,omitempty"`
}

type CompoundContext struct {
	User     *AccessUser
	Endpoint AccessComputer
	Groups   []string
	Posture  []string
}

func EvaluateCompound(compound CompoundPolicy, device Device, ctx CompoundContext) (Decision, bool) {
	matched := make([]CompoundRule, 0)
	for _, rule := range compound.Rules {
		if compoundUserMatch(rule, ctx.User) && compoundEndpointMatch(rule, ctx) && compoundDeviceMatch(rule, device) {
			matched = append(matched, rule)
		}
	}
	if len(matched) == 0 {
		return Decision{}, false
	}
	chosen := matched[0]
	priorityMode := strings.EqualFold(compound.Conflict, "priority")
	for _, candidate := range matched[1:] {
		if priorityMode {
			if candidate.Priority < chosen.Priority || (candidate.Priority == chosen.Priority && compoundRank(candidate) > compoundRank(chosen)) {
				chosen = candidate
			}
			continue
		}
		if compoundRank(candidate) > compoundRank(chosen) || (compoundRank(candidate) == compoundRank(chosen) && candidate.Priority < chosen.Priority) {
			chosen = candidate
		}
	}
	action := normAction(chosen.Action)
	decision := Decision{Action: action, RuleID: chosen.ID, Reason: "compound rule"}
	if chosen.ReadOnly && (action == Allow || action == Audit) {
		decision.ReadOnly = true
	}
	return decision, true
}

func compoundRank(rule CompoundRule) int {
	action := normAction(rule.Action)
	if action == Block {
		return 4
	}
	if rule.ReadOnly {
		return 3
	}
	if action == Audit {
		return 2
	}
	return 1
}

func compoundUserMatch(rule CompoundRule, user *AccessUser) bool {
	if len(rule.Users)+len(rule.UserSIDs)+len(rule.UserGroupIDs) == 0 {
		return true
	}
	if user == nil {
		return false
	}
	upn := strings.ToLower(strings.TrimSpace(user.UPN))
	sid := strings.TrimSpace(user.SID)
	for _, item := range rule.Users {
		if upn != "" && strings.EqualFold(strings.TrimSpace(item), upn) {
			return true
		}
	}
	for _, item := range rule.UserSIDs {
		if sid != "" && strings.TrimSpace(item) == sid {
			return true
		}
	}
	groups := map[string]bool{}
	for _, id := range user.GroupIDs {
		groups[id] = true
	}
	for _, id := range rule.UserGroupIDs {
		if groups[id] {
			return true
		}
	}
	return false
}

func compoundEndpointMatch(rule CompoundRule, ctx CompoundContext) bool {
	if len(rule.EndpointIDs)+len(rule.EndpointGroupIDs)+len(rule.Posture) == 0 {
		return true
	}
	if len(rule.EndpointIDs) > 0 {
		ok := false
		for _, id := range rule.EndpointIDs {
			if id == ctx.Endpoint.EndpointID || strings.EqualFold(id, ctx.Endpoint.Hostname) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(rule.EndpointGroupIDs) > 0 {
		groups := map[string]bool{}
		for _, id := range ctx.Groups {
			groups[id] = true
		}
		ok := false
		for _, id := range rule.EndpointGroupIDs {
			if groups[id] {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(rule.Posture) > 0 {
		flags := map[string]bool{}
		for _, item := range ctx.Posture {
			flags[strings.ToLower(item)] = true
		}
		for _, item := range rule.Posture {
			if !flags[strings.ToLower(item)] {
				return false
			}
		}
	}
	return true
}

func compoundDeviceMatch(rule CompoundRule, device Device) bool {
	if rule.VendorID == "" && rule.ProductID == "" && rule.Serial == "" && rule.Class == "" {
		return true
	}
	current := normDevice(device)
	score, ok := scoreRule(Rule{VendorID: rule.VendorID, ProductID: rule.ProductID, Serial: rule.Serial, Class: rule.Class, Match: rule.Match}, current)
	return ok && score >= 0
}
