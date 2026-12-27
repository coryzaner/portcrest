package policy

import "testing"

func TestGlobAndCIDR(t *testing.T) {
	if !GlobMatch("ENG-*", "eng-01") {
		t.Fatal("hostname glob")
	}
	if GlobMatch("a+b", "ab") {
		t.Fatal("glob must not treat + as regex")
	}
	if !IPInCIDR("192.168.68.10", "192.168.68.0/24") {
		t.Fatal("ipv4 cidr")
	}
	if IPInCIDR("192.168.69.10", "192.168.68.0/24") {
		t.Fatal("ipv4 miss")
	}
	if !IPInCIDR("2001:db8::1", "2001:db8::/32") {
		t.Fatal("ipv6 cidr")
	}
	if _, ok := ParseCIDR("192.168.0.0/33"); ok {
		t.Fatal("invalid prefix")
	}
}

func TestDynamicRulesDenyWins(t *testing.T) {
	on := true
	doc := Document{
		USB: USB{DefaultAction: "allow"},
		DynamicRules: []DynamicRule{
			{ID: "allow-office", Name: "Office read-only", Priority: 10, Action: "read_only", Enabled: &on, DeviceType: "mass_storage", IPCidrs: []string{"192.168.68.0/24"}},
			{ID: "deny-storage", Name: "Block mass storage", Priority: 50, Action: "block", Enabled: &on, DeviceType: "mass_storage"},
		},
	}
	device := Device{VendorID: "0951", ProductID: "1666", Serial: "ABC", Class: "storage", Name: "Kingston"}
	got := EvaluateWith(doc, device, CompoundContext{Endpoint: AccessComputer{Hostname: "ENG-1", IPAddresses: []string{"192.168.68.10"}}})
	if got.Action != Block || got.RuleID != "deny-storage" {
		t.Fatalf("deny should win, got %+v", got)
	}
}

func TestStaticUSBBlockBeatsDynamicAllow(t *testing.T) {
	on := true
	doc := Document{
		USB: USB{DefaultAction: "allow", Rules: []Rule{{ID: "block-abc", Action: "block", Serial: "ABC"}}},
		DynamicRules: []DynamicRule{
			{ID: "allow-storage", Name: "Allow storage", Priority: 10, Action: "allow", Enabled: &on, DeviceType: "mass_storage"},
		},
	}
	got := Evaluate(doc, Device{VendorID: "0951", ProductID: "1666", Serial: "ABC", Class: "storage", Name: "Kingston"})
	if got.Action != Block || got.RuleID != "block-abc" {
		t.Fatalf("static block should win, got %+v", got)
	}
}

func TestMappedIPv6AndDeviceTypeParity(t *testing.T) {
	if !IPInCIDR("::ffff:192.168.68.10", "192.168.68.0/24") {
		t.Fatal("mapped ipv6 should match ipv4 cidr")
	}
	if DeviceTypeOf(Device{Class: "bluetooth", Name: "Flash Radio"}) != "bluetooth" {
		t.Fatal("bluetooth class should win over flash in the name")
	}
}
