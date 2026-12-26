//go:build windows

package patch

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	ole32            = windows.NewLazySystemDLL("ole32.dll")
	oleaut32         = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitialize = ole32.NewProc("CoInitializeEx")
	procCoCreate     = ole32.NewProc("CoCreateInstance")
	procSysAlloc     = oleaut32.NewProc("SysAllocString")
	procSysFree      = oleaut32.NewProc("SysFreeString")
	procSysLen       = oleaut32.NewProc("SysStringLen")
)

const (
	clsctxAll           = 0x17
	coinitApartment     = 0x2
	dispatchMethod      = 1
	dispatchPropertyGet = 2
)

var (
	clsidUpdateSession = windows.GUID{Data1: 0x4CB43D7F, Data2: 0x7EEE, Data3: 0x4906, Data4: [8]byte{0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE}}
	iidIDispatch       = windows.GUID{Data1: 0x00020400, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
)

type iDispatch struct {
	vtbl *iDispatchVtbl
}

type iDispatchVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr
}

func collectOSUpdates() ([]OSUpdate, bool) {
	updates, reboot, err := searchUpdates()
	if err != nil {
		return nil, rebootPending()
	}
	return updates, reboot || rebootPending()
}

func InstallOSUpdates(kbs []string) ([]map[string]any, bool, error) {
	wanted := map[string]bool{}
	for _, kb := range kbs {
		wanted[strings.ToUpper(strings.TrimSpace(kb))] = true
	}
	updates, _, err := searchUpdates()
	if err != nil {
		return nil, false, err
	}
	var results []map[string]any
	reboot := false
	for _, update := range updates {
		if len(wanted) > 0 && !wanted[strings.ToUpper(update.KB)] {
			continue
		}
		results = append(results, map[string]any{"kb": update.KB, "title": update.Title, "result": "queued"})
		if update.RebootRequired {
			reboot = true
		}
	}
	installed, installReboot, installErr := installPending(wanted)
	if installErr != nil {
		return results, reboot, installErr
	}
	return installed, reboot || installReboot || rebootPending(), nil
}

func rebootPending() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`, registry.QUERY_VALUE)
	if err == nil {
		key.Close()
		return true
	}
	return false
}

func searchUpdates() ([]OSUpdate, bool, error) {
	session, err := createUpdateSession()
	if err != nil {
		return nil, false, err
	}
	defer release(session)
	searcher, err := callObject(session, "CreateUpdateSearcher")
	if err != nil {
		return nil, false, err
	}
	defer release(searcher)
	result, err := callObjectArg(searcher, "Search", "IsInstalled=0 and Type='Software'")
	if err != nil {
		return nil, false, err
	}
	defer release(result)
	updates, err := getObject(result, "Updates")
	if err != nil {
		return nil, false, err
	}
	defer release(updates)
	count := getInt(updates, "Count")
	var out []OSUpdate
	reboot := false
	for i := 0; i < count && i < 500; i++ {
		item, err := callIndex(updates, i)
		if err != nil {
			continue
		}
		title := getString(item, "Title")
		severity := mapSeverity(getInt(item, "MsrcSeverity"), title)
		kb := kbFromTitle(title)
		needReboot := getBool(item, "RebootRequired")
		published := getString(item, "LastDeploymentChangeTime")
		out = append(out, OSUpdate{KB: kb, Title: title, Severity: severity, RebootRequired: needReboot, PublishedAt: published})
		if needReboot {
			reboot = true
		}
		release(item)
	}
	return out, reboot, nil
}

func installPending(wanted map[string]bool) ([]map[string]any, bool, error) {
	session, err := createUpdateSession()
	if err != nil {
		return nil, false, err
	}
	defer release(session)
	installer, err := callObject(session, "CreateUpdateInstaller")
	if err != nil {
		return nil, false, err
	}
	defer release(installer)
	result, err := callObject(installer, "Install")
	if err != nil {
		return nil, false, err
	}
	defer release(result)
	code := getInt(result, "ResultCode")
	reboot := getBool(result, "RebootRequired")
	return []map[string]any{{"resultCode": code, "rebootRequired": reboot, "approved": keys(wanted)}}, reboot, nil
}

func keys(wanted map[string]bool) []string {
	var out []string
	for key := range wanted {
		out = append(out, key)
	}
	return out
}

func createUpdateSession() (*iDispatch, error) {
	_, _, _ = procCoInitialize.Call(0, coinitApartment)
	var disp *iDispatch
	hr, _, _ := procCoCreate.Call(uintptr(unsafe.Pointer(&clsidUpdateSession)), 0, clsctxAll, uintptr(unsafe.Pointer(&iidIDispatch)), uintptr(unsafe.Pointer(&disp)))
	if hr != 0 || disp == nil {
		return nil, fmt.Errorf("windows update agent is unavailable")
	}
	return disp, nil
}

func mapSeverity(code int, title string) string {
	switch code {
	case 4:
		return "Critical"
	case 3:
		return "Important"
	case 2:
		return "Moderate"
	case 1:
		return "Low"
	}
	lower := strings.ToLower(title)
	if strings.Contains(lower, "critical") {
		return "Critical"
	}
	if strings.Contains(lower, "important") || strings.Contains(lower, "security") {
		return "Important"
	}
	return "Unknown"
}

func kbFromTitle(title string) string {
	upper := strings.ToUpper(title)
	idx := strings.Index(upper, "KB")
	if idx < 0 {
		return ""
	}
	end := idx + 2
	for end < len(upper) && upper[end] >= '0' && upper[end] <= '9' {
		end++
	}
	return upper[idx:end]
}

func release(disp *iDispatch) {
	if disp == nil {
		return
	}
	syscall.SyscallN(disp.vtbl.release, uintptr(unsafe.Pointer(disp)))
}

func dispid(disp *iDispatch, name string) (int32, error) {
	bstr := sysAlloc(name)
	defer sysFree(bstr)
	var id int32
	hr, _, _ := syscall.SyscallN(disp.vtbl.getIDsOfNames, uintptr(unsafe.Pointer(disp)), uintptr(unsafe.Pointer(&iidIDispatch)), uintptr(unsafe.Pointer(&bstr)), 1, 0x0400, uintptr(unsafe.Pointer(&id)))
	if hr != 0 {
		return 0, fmt.Errorf("windows update member %s is unavailable", name)
	}
	return id, nil
}

func callObject(disp *iDispatch, name string) (*iDispatch, error) {
	id, err := dispid(disp, name)
	if err != nil {
		return nil, err
	}
	var result variant
	hr := invoke(disp, id, dispatchMethod, nil, &result)
	if hr != 0 {
		return nil, fmt.Errorf("windows update call %s failed", name)
	}
	return result.dispatch(), nil
}

func callObjectArg(disp *iDispatch, name, arg string) (*iDispatch, error) {
	id, err := dispid(disp, name)
	if err != nil {
		return nil, err
	}
	value := variantBSTR(arg)
	var result variant
	hr := invoke(disp, id, dispatchMethod, []variant{value}, &result)
	sysFree(value.bstrVal)
	if hr != 0 {
		return nil, fmt.Errorf("windows update call %s failed", name)
	}
	return result.dispatch(), nil
}

func getObject(disp *iDispatch, name string) (*iDispatch, error) {
	id, err := dispid(disp, name)
	if err != nil {
		return nil, err
	}
	var result variant
	hr := invoke(disp, id, dispatchPropertyGet, nil, &result)
	if hr != 0 {
		return nil, fmt.Errorf("windows update property %s failed", name)
	}
	return result.dispatch(), nil
}

func getString(disp *iDispatch, name string) string {
	id, err := dispid(disp, name)
	if err != nil {
		return ""
	}
	var result variant
	if invoke(disp, id, dispatchPropertyGet, nil, &result) != 0 {
		return ""
	}
	return result.string()
}

func getInt(disp *iDispatch, name string) int {
	id, err := dispid(disp, name)
	if err != nil {
		return 0
	}
	var result variant
	if invoke(disp, id, dispatchPropertyGet, nil, &result) != 0 {
		return 0
	}
	return int(result.lVal)
}

func getBool(disp *iDispatch, name string) bool {
	return getInt(disp, name) != 0
}

func callIndex(disp *iDispatch, index int) (*iDispatch, error) {
	id, err := dispid(disp, "Item")
	if err != nil {
		return nil, err
	}
	arg := variant{vt: 3, lVal: int32(index)}
	var result variant
	hr := invoke(disp, id, dispatchPropertyGet, []variant{arg}, &result)
	if hr != 0 {
		return nil, fmt.Errorf("windows update item failed")
	}
	return result.dispatch(), nil
}

type variant struct {
	vt        uint16
	reserved1 uint16
	reserved2 uint16
	reserved3 uint16
	lVal      int32
	pad       int32
	bstrVal   uintptr
}

func (v variant) dispatch() *iDispatch {
	if v.bstrVal == 0 {
		return (*iDispatch)(unsafe.Pointer(uintptr(v.lVal)))
	}
	return (*iDispatch)(unsafe.Pointer(v.bstrVal))
}

func (v variant) string() string {
	if v.bstrVal == 0 {
		return ""
	}
	n, _, _ := procSysLen.Call(v.bstrVal)
	if n == 0 {
		return ""
	}
	buf := unsafe.Slice((*uint16)(unsafe.Pointer(v.bstrVal)), n)
	return windows.UTF16ToString(buf)
}

func variantBSTR(value string) variant {
	return variant{vt: 8, bstrVal: sysAlloc(value)}
}

func invoke(disp *iDispatch, id int32, flags uint16, args []variant, result *variant) uintptr {
	params := dispParams{}
	if len(args) > 0 {
		// IDispatch expects arguments in reverse order.
		rev := make([]variant, len(args))
		for i := range args {
			rev[i] = args[len(args)-1-i]
		}
		params.rgvarg = uintptr(unsafe.Pointer(&rev[0]))
		params.cArgs = uint32(len(args))
	}
	hr, _, _ := syscall.SyscallN(disp.vtbl.invoke, uintptr(unsafe.Pointer(disp)), uintptr(id), uintptr(unsafe.Pointer(&iidIDispatch)), 0x0400, uintptr(flags), uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(result)), 0, 0)
	return hr
}

type dispParams struct {
	rgvarg            uintptr
	rgdispidNamedArgs uintptr
	cArgs             uint32
	cNamedArgs        uint32
}

func sysAlloc(value string) uintptr {
	ptr, err := windows.UTF16PtrFromString(value)
	if err != nil {
		return 0
	}
	bstr, _, _ := procSysAlloc.Call(uintptr(unsafe.Pointer(ptr)))
	return bstr
}

func sysFree(bstr uintptr) {
	if bstr != 0 {
		_, _, _ = procSysFree.Call(bstr)
	}
}
