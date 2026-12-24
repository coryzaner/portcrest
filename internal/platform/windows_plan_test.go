package platform

import (
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func TestWindowsPlanBlocksStorageNotKeyboards(t *testing.T) {
	doc := policy.Document{
		USB:       policy.USB{DefaultAction: "block"},
		Removable: policy.Removable{BlockExecution: true, RequireEncryption: true},
		Channels:  policy.Channels{MTP: "block", Keyboard: "block"},
		Exceptions: []policy.Exception{{
			ID: "ok", Kind: "device", Access: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "OK-1",
			Owner: "security", Reason: "company drive",
		}},
	}
	devices := []Observed{
		{Class: "hub", Instance: `USB\ROOT_HUB`},
		{Class: "keyboard", Baseline: true, Instance: `USB\VID_046D&PID_C31C\KB`},
		{Class: "storage", VendorID: "0b0d", ProductID: "5501", Serial: "NO", Instance: `USB\VID_0B0D&PID_5501\NO`},
	}
	user := policy.AccessUser{UPN: "a@example.com", SID: "S-1-5-21-1"}
	plan := WindowsPlan(doc, devices, []policy.AccessUser{user}, policy.AccessComputer{EndpointID: "ep", Hostname: "pc"}, nil, time.Now(), nil)
	joined := joinPlan(plan)
	for _, want := range []string{`USB\Class_08`, `USBSTOR\Disk`, `USBSTOR\CdRom`, "AllowDenyLayered", "Deny_Execute", "RDVDenyWriteAccess"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s\n%s", want, joined)
		}
	}
	for _, banned := range []string{"USB\\Class_03", "DenyUnspecified", "ROOT_HUB", "VID_046D", `USB\VID_1F90`, `USB\VID_1A2B&PID_1001\OK-1`} {
		if strings.Contains(joined, banned) {
			t.Fatalf("plan should not contain %s", banned)
		}
	}
	if len(plan.Disable) != 1 || plan.Disable[0] != `USB\VID_0B0D&PID_5501\NO` {
		t.Fatalf("disable list %#v", plan.Disable)
	}
	if plan.WifiName != "" || plan.BluetoothOff {
		t.Fatal("wifi and bluetooth radios are not changed from this policy")
	}
	open := WindowsPlan(policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "write"}, Channels: policy.Channels{MTP: "allow"}}, nil, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), nil)
	text := joinPlan(open)
	if !strings.Contains(text, `USB\Class_08`) {
		t.Fatal("class deny stays until a present drive scans clean")
	}
	if strings.Contains(text, "AllowInstanceIDs\n1") {
		t.Fatal(text)
	}
}

func TestLiveDisableDefaultsToStorage(t *testing.T) {
	t.Setenv("USBC_LIVE_USB", "")
	if LiveUSBMode() != "storage" || !FilterLiveDisable("storage") || FilterLiveDisable("keyboard") {
		t.Fatal(LiveUSBMode())
	}
	t.Setenv("USBC_LIVE_USB", "0")
	if FilterLiveDisable("storage") {
		t.Fatal("0 opts out of live disable")
	}
	t.Setenv("USBC_LIVE_USB", "1")
	if !FilterLiveDisable("keyboard") || FilterLiveDisable("hub") {
		t.Fatal("1 disables blocked classes and still skips hubs")
	}
	if !HomeEdition("Core") || HomeEdition("Professional") {
		t.Fatal("home edition")
	}
}

func TestWindowsAllowsOnlyAfterACleanScan(t *testing.T) {
	doc := policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "write"}, Channels: policy.Channels{MTP: "allow"}}
	user := policy.AccessUser{UPN: "finance@example.com", SID: "S-1-5-21-1"}
	device := Observed{Class: "storage", VendorID: "1a2b", ProductID: "1001", Serial: "OK-1", Instance: `USB\VID_1A2B&PID_1001\OK-1`, Mount: `E:\`, Blocks: []string{`E:\`, `F:\`}}
	var scanned []string
	var ages []time.Duration
	var writes []Plan
	clean := scanFunc(func(path, mode string, maxAge time.Duration) ScanResult {
		if len(writes) == 0 {
			t.Fatal("scan ran before the quarantine policy was written")
		}
		scanned = append(scanned, path)
		ages = append(ages, maxAge)
		if mode != "enforce" {
			t.Fatalf("mode %s", mode)
		}
		return ScanResult{Result: "clean"}
	})
	if err := EnforceWindows(doc, []Observed{device}, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), clean, func(plan Plan) error {
		writes = append(writes, plan)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 2 {
		t.Fatalf("writes %d", len(writes))
	}
	firstPlan := writes[0]
	first := joinPlan(firstPlan)
	if !strings.Contains(first, "Deny_Write") || !strings.Contains(first, "Deny_Execute") || strings.Contains(first, `USB\VID_1A2B&PID_1001\OK-1`) {
		t.Fatalf("quarantine\n%s", first)
	}
	if dwordNamed(firstPlan, "DenyDeviceIDs") != "1" || dwordNamed(firstPlan, "Deny_Read") != "1" || clearsKey(firstPlan, `DenyDeviceIDs`) {
		t.Fatalf("quarantine opened the deny\n%s", first)
	}
	if !strings.Contains(first, `USB\Class_08`) {
		t.Fatal("class deny was dropped while scanning")
	}
	if strings.Contains(first, "AllowInstanceIDs\n1") {
		t.Fatalf("quarantine installed an allow\n%s", first)
	}
	if len(scanned) != 2 || scanned[0] == "" {
		t.Fatalf("scanned %#v", scanned)
	}
	for _, path := range []string{`E:\`, `F:\`} {
		if !contains(scanned, path) {
			t.Fatalf("missing scan %s in %#v", path, scanned)
		}
	}
	if len(ages) == 0 || ages[0] != 72*time.Hour {
		t.Fatalf("signature age %#v", ages)
	}
	second := writes[1]
	if !strings.Contains(joinPlan(second), `USB\Class_08`) || !strings.Contains(instanceAllows(second), `USB\VID_1A2B&PID_1001\OK-1`) {
		t.Fatalf("clean drive\n%s", joinPlan(second))
	}
	for _, result := range []string{"", "failed", "incomplete", "infected"} {
		blocked := WindowsPlan(doc, []Observed{device}, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), scanFunc(func(string, string, time.Duration) ScanResult {
			return ScanResult{Result: result}
		}))
		if instanceAllows(blocked) != "" {
			t.Fatalf("result %q still allowed\n%s", result, instanceAllows(blocked))
		}
		if !strings.Contains(joinPlan(blocked), `USB\Class_08`) {
			t.Fatal("class deny dropped")
		}
	}
	noEngine := WindowsPlan(doc, []Observed{device}, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), nil)
	if instanceAllows(noEngine) != "" || !strings.Contains(joinPlan(noEngine), `USB\Class_08`) {
		t.Fatal("missing scanner still allowed the drive")
	}
	missing := WindowsPlan(doc, []Observed{{Class: "storage", VendorID: "1a2b", ProductID: "1001", Serial: "OK-1", Instance: "no-path"}}, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), clean)
	if instanceAllows(missing) != "" {
		t.Fatal("a drive with no path was allowed")
	}
	unresolved := WindowsPlan(doc, []Observed{device}, []policy.AccessUser{{UPN: "finance", Unresolved: true}}, policy.AccessComputer{}, nil, time.Now(), clean)
	if instanceAllows(unresolved) != "" {
		t.Fatal("unresolved session was allowed")
	}
	exempt := policy.Document{Exceptions: []policy.Exception{{
		ID: "ok", Kind: "device", Access: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "OK-1", ScanExempt: true,
		Owner: "security", Reason: "logged exempt",
	}}}
	var exemptScans int
	allowed := WindowsPlan(exempt, nil, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), scanFunc(func(string, string, time.Duration) ScanResult {
		exemptScans++
		return ScanResult{Result: "infected"}
	}))
	if exemptScans != 0 || !strings.Contains(instanceAllows(allowed), `USB\VID_1A2B&PID_1001\OK-1`) {
		t.Fatalf("scan exempt scans=%d\n%s", exemptScans, instanceAllows(allowed))
	}
	staleDoc := doc
	staleDoc.Scan.MaxSignatureAgeHours = 48
	var staleAge time.Duration
	_ = WindowsPlan(staleDoc, []Observed{device}, []policy.AccessUser{user}, policy.AccessComputer{}, nil, time.Now(), scanFunc(func(_, _ string, age time.Duration) ScanResult {
		staleAge = age
		return ScanResult{Result: "failed"}
	}))
	if staleAge != 48*time.Hour {
		t.Fatalf("age %s", staleAge)
	}
}

func TestQuarantineStaysClosedUntilScanAndAllow(t *testing.T) {
	plan := QuarantinePlan()
	if dwordNamed(plan, "DenyDeviceIDs") != "1" || dwordNamed(plan, "Deny_Read") != "1" || dwordNamed(plan, "Deny_Write") != "1" {
		t.Fatalf("%s", joinPlan(plan))
	}
	if clearsKey(plan, `DenyDeviceIDs`) || instanceAllows(plan) != "" {
		t.Fatal("quarantine cleared a deny or installed an allow")
	}
	device := Observed{Class: "storage", VendorID: "1a2b", ProductID: "1001", Serial: "OK-1", Mount: `E:\`, Blocks: []string{`E:\`, `\\?\Volume{abc}\`}}
	targets := scanTargets(device)
	if len(targets) != 1 || targets[0] != `\\?\Volume{abc}\` {
		t.Fatalf("scan targets %#v", targets)
	}
}

func dwordNamed(plan Plan, name string) string {
	for _, value := range plan.Registry {
		if value.Kind == "dword" && value.Name == name {
			return value.Data
		}
	}
	return ""
}

func clearsKey(plan Plan, suffix string) bool {
	for _, value := range plan.Registry {
		if value.Kind == "clear" && strings.HasSuffix(value.Key, suffix) {
			return true
		}
	}
	return false
}

func instanceAllows(plan Plan) string {
	var parts []string
	for _, value := range plan.Registry {
		if strings.HasSuffix(value.Key, `AllowInstanceIDs`) && value.Kind == "string" {
			parts = append(parts, value.Data)
		}
	}
	return strings.Join(parts, "\n")
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

type scanFunc func(path, mode string, maxAge time.Duration) ScanResult

func (fn scanFunc) Scan(path, mode string, maxAge time.Duration) ScanResult {
	return fn(path, mode, maxAge)
}

func TestVolumeHintMatchesTheSerial(t *testing.T) {
	devices := []Observed{{Class: "storage", Serial: "OK-1", VendorID: "1a2b", ProductID: "1001", Instance: `USB\VID_1A2B&PID_1001\OK-1`}}
	attachVolumes(devices, []Volume{
		{Path: `E:\`, Hint: `USBSTOR#Disk&Ven_&Prod_&Rev_#OK-1&0`},
		{Path: `C:\`, Hint: "HarddiskVolume1"},
		{Path: `F:\`, Hint: "ok-1 partition"},
	})
	if devices[0].Mount != `E:\` || len(devices[0].Blocks) != 2 {
		t.Fatalf("%#v", devices[0])
	}
	if volumePath(`\DosDevices\E:`) != `E:\` || volumePath(`\??\Volume{abc-1}`) != `\\?\Volume{abc-1}\` {
		t.Fatal(volumePath(`\DosDevices\E:`), volumePath(`\??\Volume{abc-1}`))
	}
	raw := []byte{'O', 0, 'K', 0, '-', 0, '1', 0}
	if decodeMountHint(raw) != "OK-1" {
		t.Fatal(decodeMountHint(raw))
	}
}

func joinPlan(plan Plan) string {
	parts := append([]string{}, plan.Disable...)
	parts = append(parts, plan.WifiName)
	for _, value := range plan.Registry {
		parts = append(parts, value.Key, value.Name, value.Data)
	}
	return strings.Join(parts, "\n")
}
