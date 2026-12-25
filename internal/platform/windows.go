//go:build windows

package platform

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"usbcontrol.dev/agent/internal/policy"
)

type windowsEnforcer struct {
	opts Options
	root registry.Key
}

func New(_ string, opts Options) (Enforcer, error) {
	return &windowsEnforcer{opts: opts, root: registry.LOCAL_MACHINE}, nil
}

func (e *windowsEnforcer) SetAccess(subjects []policy.AccessUser, endpointID, hostname, keyboard, compliance string, scan policy.ScanSettings) {
	e.opts.Subjects = subjects
	e.opts.EndpointID = endpointID
	e.opts.Hostname = hostname
	e.opts.Confirmed = keyboard
	e.opts.Compliance = compliance
	e.opts.Scanner = NewLiveScanner(scan)
}

func (e *windowsEnforcer) SetEndpointGroups(ids []string) {
	e.opts.EndpointGroups = append([]string{}, ids...)
}

func (e *windowsEnforcer) Scan() ([]Observed, error) {
	devices, err := scanWindowsUSB()
	if err != nil {
		return nil, err
	}
	for i := range devices {
		if e.opts.Confirmed != "" && devices[i].Instance == e.opts.Confirmed && devices[i].Class == "keyboard" {
			devices[i].Baseline = true
		}
	}
	return devices, nil
}

func (e *windowsEnforcer) Apply(doc policy.Document, grants []policy.Grant, devices []Observed) error {
	if HomeEdition(readEdition(e.root)) {
		return nil
	}
	computer := policy.AccessComputer{EndpointID: e.opts.EndpointID, Hostname: e.opts.Hostname, Compliance: e.opts.Compliance, GroupIDs: e.opts.EndpointGroups}
	if e.opts.DryRun {
		_ = WindowsPlan(doc, devices, e.opts.Subjects, computer, grants, now(), e.opts.Scanner)
		return nil
	}
	return EnforceWindows(doc, devices, e.opts.Subjects, computer, grants, now(), e.opts.Scanner, func(plan Plan) error {
		if err := ApplyRegistry(e.root, plan.Registry); err != nil {
			return err
		}
		return maybeDisable(plan.Disable, devices)
	})
}

func (e *windowsEnforcer) Watch(ctx context.Context, wake chan<- struct{}) error {
	return watchDeviceChanges(ctx, wake)
}

func ApplyRegistry(root registry.Key, values []RegValue) error {
	grouped := map[string][]RegValue{}
	var order []string
	for _, value := range values {
		if _, ok := grouped[value.Key]; !ok {
			order = append(order, value.Key)
		}
		grouped[value.Key] = append(grouped[value.Key], value)
	}
	for _, keyPath := range order {
		key, _, err := registry.CreateKey(root, keyPath, registry.CREATE_SUB_KEY|registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			return err
		}
		for i := 1; i <= 64; i++ {
			_ = key.DeleteValue(strconv.Itoa(i))
		}
		for _, value := range grouped[keyPath] {
			if value.Kind == "clear" {
				continue
			}
			if value.Kind == "dword" {
				parsed, err := strconv.ParseUint(value.Data, 10, 32)
				if err != nil {
					key.Close()
					return err
				}
				if err := key.SetDWordValue(value.Name, uint32(parsed)); err != nil {
					key.Close()
					return err
				}
			} else if err := key.SetStringValue(value.Name, value.Data); err != nil {
				key.Close()
				return err
			}
		}
		key.Close()
	}
	return nil
}

func maybeDisable(ids []string, devices []Observed) error {
	classOf := map[string]string{}
	for _, device := range devices {
		classOf[strings.ToUpper(device.Instance)] = device.Class
	}
	filtered := make([]string, 0, len(ids))
	for _, id := range ids {
		if FilterLiveDisable(classOf[strings.ToUpper(id)]) {
			filtered = append(filtered, id)
		}
	}
	ids = filtered
	if len(ids) == 0 {
		return nil
	}
	handle, err := windows.SetupDiGetClassDevsEx(nil, "USB", 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return err
	}
	defer handle.Close()
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[strings.ToUpper(id)] = true
	}
	for i := 0; ; i++ {
		data, err := handle.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		instance, err := windows.SetupDiGetDeviceInstanceId(handle, data)
		if err != nil || !wanted[strings.ToUpper(instance)] {
			continue
		}
		params := windows.PropChangeParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_PROPERTYCHANGE),
			StateChange:        windows.DICS_DISABLE,
			Scope:              windows.DICS_FLAG_GLOBAL,
		}
		if err := windows.SetupDiSetClassInstallParams(handle, data, &params.ClassInstallHeader, uint32(unsafe.Sizeof(params))); err == nil {
			_ = windows.SetupDiCallClassInstaller(windows.DIF_PROPERTYCHANGE, handle, data)
		}
		proc := windows.NewLazySystemDLL("cfgmgr32.dll").NewProc("CM_Disable_DevNode")
		_, _, _ = proc.Call(uintptr(data.DevInst), 0)
	}
	return nil
}

var vidpid = regexp.MustCompile(`(?i)VID_([0-9A-F]{4}).{0,8}PID_([0-9A-F]{4})`)

func scanWindowsUSB() ([]Observed, error) {
	seen := map[string]bool{}
	var devices []Observed
	for _, enumerator := range []string{"USB", "USBSTOR", "SCSI"} {
		found, err := scanEnumerator(enumerator)
		if err != nil && enumerator == "USB" && len(devices) == 0 {
			return nil, err
		}
		for _, device := range found {
			if device.Instance == "" || seen[strings.ToUpper(device.Instance)] {
				continue
			}
			seen[strings.ToUpper(device.Instance)] = true
			devices = append(devices, device)
		}
	}
	attachVolumes(devices, mountedVolumes())
	AnnotateBitLocker(devices, bitLockerLookup)
	return devices, nil
}

func mountedVolumes() []Volume {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\MountedDevices`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return nil
	}
	var volumes []Volume
	for _, name := range names {
		path := volumePath(name)
		if path == "" {
			continue
		}
		raw, _, err := key.GetBinaryValue(name)
		if err != nil {
			continue
		}
		volumes = append(volumes, Volume{Path: path, Hint: decodeMountHint(raw)})
	}
	return volumes
}

func scanEnumerator(enumerator string) ([]Observed, error) {
	handle, err := windows.SetupDiGetClassDevsEx(nil, enumerator, 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	var devices []Observed
	for i := 0; ; i++ {
		data, err := handle.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		instance, err := windows.SetupDiGetDeviceInstanceId(handle, data)
		if err != nil {
			continue
		}
		hardware := asString(mustProp(handle, data, windows.SPDRP_HARDWAREID))
		compatible := asString(mustProp(handle, data, windows.SPDRP(2)))
		className := asString(mustProp(handle, data, windows.SPDRP_CLASS))
		name := asString(mustProp(handle, data, windows.SPDRP_DEVICEDESC))
		class, hub, bus := ClassifyWindows(className, hardware, compatible, instance)
		vendor, product := "", ""
		if match := vidpid.FindStringSubmatch(hardware + " " + compatible + " " + instance); len(match) == 3 {
			vendor, product = match[1], match[2]
		}
		devices = append(devices, Observed{
			VendorID: vendor, ProductID: product, Serial: SerialFromInstance(instance), Class: class, Name: name,
			Instance: instance, Hub: hub, Bus: bus,
		})
	}
	return devices, nil
}

func readEdition(root registry.Key) string {
	key, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("EditionID")
	if err != nil {
		return ""
	}
	return value
}

func mustProp(handle windows.DevInfo, data *windows.DevInfoData, property windows.SPDRP) interface{} {
	value, err := windows.SetupDiGetDeviceRegistryProperty(handle, data, property)
	if err != nil {
		return ""
	}
	return value
}

func asString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []string:
		return strings.Join(typed, " ")
	default:
		return fmt.Sprint(typed)
	}
}

// bitLockerLookup asks manage-bde for one volume. Failure or an unrecognized status stays unknown.
func bitLockerLookup(mount string) *bool {
	letter := strings.TrimSpace(mount)
	if len(letter) < 2 || letter[1] != ':' {
		return nil
	}
	out, err := exec.Command("manage-bde", "-status", letter[:2]).Output()
	if err != nil {
		return nil
	}
	return ParseBitLockerStatus(string(out))
}

func mapWindowsClass(className, hardware, instance string) (string, bool) {
	text := strings.ToLower(hardware + " " + instance + " " + className)
	if strings.Contains(text, "root_hub") || strings.EqualFold(className, "USBHub") {
		return "hub", true
	}
	if strings.Contains(text, "usbstor") || strings.Contains(text, `usb\class_08`) {
		return "storage", false
	}
	if strings.EqualFold(className, "Keyboard") || strings.Contains(text, `usb\class_03`) {
		return "keyboard", false
	}
	if strings.EqualFold(className, "WPD") {
		return "mtp", false
	}
	if strings.EqualFold(className, "Camera") || strings.EqualFold(className, "Image") {
		return "camera", false
	}
	if strings.EqualFold(className, "Printer") {
		return "printer", false
	}
	return "other", false
}
