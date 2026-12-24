package platform

import (
	"fmt"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

const (
	restrictionsKey = `Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
	diskGUID        = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
	cdGUID          = "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"
	wpdGUID         = "{6AC27878-A6FA-4155-BA85-F98F491D4F33}"
	storageKey      = `Software\Policies\Microsoft\Windows\RemovableStorageDevices`
	fveKey          = `Software\Policies\Microsoft\FVE`
)

type RegValue struct {
	Key  string
	Name string
	Kind string
	Data string
}

type Plan struct {
	Registry     []RegValue
	Disable      []string
	WifiName     string
	BluetoothOff bool
	NotEnforcing bool
}

func storageClassDenies() []string {
	return []string{
		`USB\Class_08`,
		`USBSTOR\Disk`,
		`USBSTOR\CdRom`,
		`USBSTOR\Floppy`,
		`USB\Class_08&SubClass_06&Prot_50`,
		`USB\Class_08&SubClass_06&Prot_62`,
	}
}

func QuarantinePlan() Plan {
	plan := Plan{Registry: []RegValue{
		dword(restrictionsKey, "DenyDeviceIDs", "1"),
		dword(restrictionsKey, "DenyDeviceIDsRetroactive", "1"),
		dword(restrictionsKey, "AllowDenyLayered", "1"),
		dword(restrictionsKey, "AllowDeviceIDs", "0"),
		clear(restrictionsKey + `\AllowDeviceIDs`),
		dword(restrictionsKey, "AllowInstanceIDs", "0"),
		clear(restrictionsKey + `\AllowInstanceIDs`),
		dword(storageKey+`\`+diskGUID, "Deny_Read", "1"),
		dword(storageKey+`\`+diskGUID, "Deny_Write", "1"),
		dword(storageKey+`\`+diskGUID, "Deny_Execute", "1"),
	}}
	for i, id := range storageClassDenies() {
		plan.Registry = append(plan.Registry, str(restrictionsKey+`\DenyDeviceIDs`, fmt.Sprintf("%d", i+1), id))
	}
	return plan
}

// EnforceWindows keeps removable storage denied while the scan runs, then writes the real plan.
// DenyDeviceIDs and Deny_Read stay in force. A volume is allowed only after it scans clean and policy allows it.
func EnforceWindows(doc policy.Document, devices []Observed, users []policy.AccessUser, computer policy.AccessComputer, grants []policy.Grant, now time.Time, scanner Scanner, write func(Plan) error) error {
	if err := write(QuarantinePlan()); err != nil {
		return err
	}
	return write(WindowsPlan(doc, devices, users, computer, grants, now, scanner))
}

func WindowsPlan(doc policy.Document, devices []Observed, users []policy.AccessUser, computer policy.AccessComputer, grants []policy.Grant, now time.Time, scanner Scanner) Plan {
	var plan Plan
	machine := policy.MachinePlanFor(doc, users, computer, grants, now)
	machine = gateStorage(doc, devices, users, computer, grants, now, scanner, machine)
	plan.Registry = append(plan.Registry,
		dword(restrictionsKey, "DenyDeviceIDsRetroactive", "1"),
		dword(restrictionsKey, "AllowDenyLayered", "1"),
		dword(restrictionsKey, "AllowDeviceIDs", "0"),
		clear(restrictionsKey+`\AllowDeviceIDs`),
		dword(restrictionsKey, "DenyDeviceIDs", "1"),
	)
	for i, id := range storageClassDenies() {
		plan.Registry = append(plan.Registry, str(restrictionsKey+`\DenyDeviceIDs`, fmt.Sprintf("%d", i+1), id))
	}
	if len(machine.Instances) == 0 {
		plan.Registry = append(plan.Registry, dword(restrictionsKey, "AllowInstanceIDs", "0"), clear(restrictionsKey+`\AllowInstanceIDs`))
	} else {
		plan.Registry = append(plan.Registry, dword(restrictionsKey, "AllowInstanceIDs", "1"))
		count := 0
		for _, item := range machine.Instances {
			if count >= 64 {
				break
			}
			vendor, vendorOK := canonical(item.VendorID)
			product, productOK := canonical(item.ProductID)
			serial := sanitize(item.Serial)
			if !vendorOK || !productOK || vendor == "" || product == "" || serial == "" {
				continue
			}
			count++
			id := fmt.Sprintf(`USB\VID_%s&PID_%s\%s`, strings.ToUpper(vendor), strings.ToUpper(product), serial)
			plan.Registry = append(plan.Registry, str(restrictionsKey+`\AllowInstanceIDs`, fmt.Sprintf("%d", count), id))
		}
	}
	readOnly := machine.ReadOnly
	for _, item := range machine.Instances {
		if item.Access == "read" {
			readOnly = true
		}
	}
	fullyBlocked := !machine.Open && len(machine.Instances) == 0
	plan.Registry = append(plan.Registry,
		dword(storageKey+`\`+diskGUID, "Deny_Read", bit(fullyBlocked)),
		dword(storageKey+`\`+diskGUID, "Deny_Write", bit(fullyBlocked || readOnly)),
		dword(storageKey+`\`+diskGUID, "Deny_Execute", bit(doc.Removable.BlockExecution)),
		dword(storageKey+`\`+cdGUID, "Deny_Execute", bit(doc.Removable.BlockExecution)),
		dword(fveKey, "RDVDenyWriteAccess", bit(doc.Removable.RequireEncryption)),
		dword(fveKey, "RDVDenyCrossOrg", bit(doc.Removable.RequireEncryption)),
	)
	mtpBlock := doc.Channels.MTP == "" || strings.EqualFold(doc.Channels.MTP, "block")
	for _, name := range []string{"Deny_Read", "Deny_Write", "Deny_Execute"} {
		plan.Registry = append(plan.Registry, dword(storageKey+`\`+wpdGUID, name, bit(mtpBlock)))
	}
	seen := map[string]bool{}
	for _, effect := range Effects(doc, grants, devices, now, users, computer) {
		if effect.Deauthorize && effect.Device.Instance != "" && effect.Device.Class != "hub" && !seen[effect.Device.Instance] {
			seen[effect.Device.Instance] = true
			plan.Disable = append(plan.Disable, effect.Device.Instance)
		}
	}
	for _, device := range devices {
		if device.Class != "storage" && device.Class != "volume" {
			continue
		}
		if device.Instance == "" || seen[device.Instance] || instanceAllowed(machine.Instances, device) {
			continue
		}
		seen[device.Instance] = true
		plan.Disable = append(plan.Disable, device.Instance)
	}
	return plan
}

func gateStorage(doc policy.Document, devices []Observed, users []policy.AccessUser, computer policy.AccessComputer, grants []policy.Grant, now time.Time, scanner Scanner, machine policy.MachinePlan) policy.MachinePlan {
	maxAge := time.Duration(doc.Scan.MaxSignatureAgeHours) * time.Hour
	if maxAge <= 0 {
		maxAge = 72 * time.Hour
	}
	allowed := map[string]policy.Exception{}
	add := func(item policy.Exception) {
		vendor, vendorOK := canonical(item.VendorID)
		product, productOK := canonical(item.ProductID)
		serial := sanitize(item.Serial)
		if !vendorOK || !productOK || vendor == "" || product == "" || serial == "" {
			return
		}
		item.VendorID, item.ProductID, item.Serial = vendor, product, serial
		allowed[instanceKey(item)] = item
	}
	for _, item := range exemptInstances(doc, users, computer, grants, now) {
		add(item)
	}
	for _, device := range devices {
		if device.Class != "storage" && device.Class != "volume" {
			continue
		}
		decision, scanMode := storageDecision(doc, grants, device, now, users, computer)
		if decision.Action == policy.Block {
			continue
		}
		item := policy.Exception{Kind: "device", Access: "allow", VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial}
		if decision.ReadOnly || decision.Action == policy.Audit {
			item.Access = "read"
		}
		if scanMode == "skip" {
			item.ScanExempt = true
			if doc.DLP.Enabled && !dlpAllows(doc, device, users) {
				continue
			}
			add(item)
			continue
		}
		mode := scanMode
		if mode == "" {
			mode = "enforce"
		}
		if storageReleased(doc, device, users, scanner, mode, maxAge, nil, now) {
			add(item)
		}
	}
	machine.Open = false
	machine.Instances = nil
	for _, item := range allowed {
		machine.Instances = append(machine.Instances, item)
	}
	return machine
}

func exemptInstances(doc policy.Document, users []policy.AccessUser, computer policy.AccessComputer, grants []policy.Grant, now time.Time) []policy.Exception {
	active := policy.ActiveSessions(users)
	if len(active) == 0 {
		return nil
	}
	var out []policy.Exception
	for _, item := range doc.Exceptions {
		if !item.ScanExempt || item.Kind != "device" || item.Access == "deny" {
			continue
		}
		ok := true
		for i := range active {
			person := active[i]
			decision := policy.DecideStorage(doc, &person, policy.AccessDevice{VendorID: item.VendorID, ProductID: item.ProductID, Serial: item.Serial}, computer, grants, now)
			if decision.Access == policy.LevelBlock || decision.Scan != "skip" {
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

func instanceAllowed(items []policy.Exception, device Observed) bool {
	for _, item := range items {
		if strings.EqualFold(item.VendorID, device.VendorID) && strings.EqualFold(item.ProductID, device.ProductID) && item.Serial == device.Serial && item.Serial != "" {
			return true
		}
	}
	return false
}

func instanceKey(item policy.Exception) string {
	return strings.ToUpper(item.VendorID) + "|" + strings.ToUpper(item.ProductID) + "|" + item.Serial
}

func bit(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

func dword(key, name, data string) RegValue {
	return RegValue{Key: key, Name: name, Kind: "dword", Data: data}
}
func str(key, name, data string) RegValue {
	return RegValue{Key: key, Name: name, Kind: "string", Data: data}
}
func clear(key string) RegValue {
	return RegValue{Key: key, Name: "USBControlClear", Kind: "clear", Data: "1"}
}
