package policy

import "testing"

func TestCompoundUserEndpointDeviceAndDenyOverrides(t *testing.T) {
	device := Device{VendorID: "0b0d", ProductID: "5501", Serial: "LAB-1", Class: "storage"}
	user := AccessUser{UPN: "alex@example.com", GroupIDs: []string{"grp_contractors"}}
	allow := CompoundRule{ID: "allow", Action: "allow", Priority: 1, Users: []string{"alex@example.com"}, Serial: "LAB-1", Class: "storage"}
	block := CompoundRule{ID: "block", Action: "block", Priority: 50, UserGroupIDs: []string{"grp_contractors"}, EndpointIDs: []string{"ep_lab"}, Class: "storage"}
	got, ok := EvaluateCompound(CompoundPolicy{Conflict: "deny-overrides", Rules: []CompoundRule{allow, block}}, device, CompoundContext{User: &user, Endpoint: AccessComputer{EndpointID: "ep_lab"}})
	if !ok || got.Action != Block || got.RuleID != "block" {
		t.Fatalf("deny-overrides = %+v ok=%v", got, ok)
	}
	if _, ok := EvaluateCompound(CompoundPolicy{Rules: []CompoundRule{allow}}, device, CompoundContext{User: &AccessUser{UPN: "other@example.com"}, Endpoint: AccessComputer{EndpointID: "ep_lab"}}); ok {
		t.Fatal("wrong user must not match")
	}
}

func TestCompoundPriorityOrder(t *testing.T) {
	device := Device{VendorID: "0b0d", ProductID: "5501", Serial: "LAB-1", Class: "storage"}
	user := AccessUser{UPN: "alex@example.com"}
	got, ok := EvaluateCompound(CompoundPolicy{Conflict: "priority", Rules: []CompoundRule{
		{ID: "later", Action: "block", Priority: 20, Users: []string{"alex@example.com"}, Class: "storage"},
		{ID: "first", Action: "allow", Priority: 5, Users: []string{"alex@example.com"}, Class: "storage"},
	}}, device, CompoundContext{User: &user})
	if !ok || got.RuleID != "first" {
		t.Fatalf("priority = %+v ok=%v", got, ok)
	}
}
