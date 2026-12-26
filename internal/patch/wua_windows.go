//go:build windows

package patch

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	ole32              = windows.NewLazySystemDLL("ole32.dll")
	oleaut32           = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitialize   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize = ole32.NewProc("CoUninitialize")
	procCoCreate       = ole32.NewProc("CoCreateInstance")
	procSysAlloc       = oleaut32.NewProc("SysAllocString")
	procSysFree        = oleaut32.NewProc("SysFreeString")
	procSysLen         = oleaut32.NewProc("SysStringLen")
)

const (
	clsctxAll              = 0x17
	coinitApartment        = 0x2
	dispatchMethod         = 1
	dispatchPropertyGet    = 2
	dispatchPropertyPut    = 4
	dispatchPropertyPutRef = 8
)

var (
	clsidUpdateColl = windows.GUID{Data1: 0x13639463, Data2: 0x00DB, Data3: 0x4646, Data4: [8]byte{0x80, 0x3D, 0x52, 0x80, 0x26, 0x14, 0x0D, 0x88}}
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
	updates, _, err := searchUpdates()
	if err != nil {
		return nil, false, err
	}
	selected := FilterOSUpdates(updates, kbs)
	var results []map[string]any
	reboot := false
	for _, update := range selected {
		results = append(results, map[string]any{"kb": update.KB, "title": update.Title, "result": "queued"})
		if update.RebootRequired {
			reboot = true
		}
	}
	if len(selected) == 0 {
		return results, rebootPending(), nil
	}
	installed, installReboot, installErr := installSelected(kbs)
	if installErr != nil {
		return installed, reboot || installReboot, installErr
	}
	if len(installed) > 0 {
		if code, ok := installed[0]["resultCode"].(int); ok && !WuaResultOK(code) {
			return installed, reboot || installReboot, fmt.Errorf("windows update install failed with result code %d", code)
		}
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

func withCOM(fn func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := procCoInitialize.Call(0, coinitApartment)
	if hr == 0 || hr == 1 { // S_OK or S_FALSE
		defer procCoUninitialize.Call()
	}
	fn()
}

func searchUpdates() (updates []OSUpdate, reboot bool, err error) {
	withCOM(func() {
		updates, reboot, err = searchUpdatesLocked()
	})
	return updates, reboot, err
}

func searchUpdatesLocked() ([]OSUpdate, bool, error) {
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

func installSelected(kbs []string) (rows []map[string]any, reboot bool, err error) {
	withCOM(func() {
		rows, reboot, err = installSelectedLocked(kbs)
	})
	return rows, reboot, err
}

func installSelectedLocked(kbs []string) ([]map[string]any, bool, error) {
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
	found, err := callObjectArg(searcher, "Search", "IsInstalled=0 and Type='Software'")
	if err != nil {
		return nil, false, err
	}
	defer release(found)
	available, err := getObject(found, "Updates")
	if err != nil {
		return nil, false, err
	}
	defer release(available)
	coll, err := createUpdateColl()
	if err != nil {
		return nil, false, err
	}
	defer release(coll)
	count := getInt(available, "Count")
	var approved []string
	for i := 0; i < count && i < 500; i++ {
		item, err := callIndex(available, i)
		if err != nil || item == nil {
			continue
		}
		title := getString(item, "Title")
		kb := kbFromTitle(title)
		keep := len(kbs) == 0
		for _, want := range kbs {
			if NormalizeKB(want) == NormalizeKB(kb) {
				keep = true
				break
			}
		}
		if keep {
			if err := callAdd(coll, item); err != nil {
				release(item)
				return nil, false, err
			}
			approved = append(approved, kb)
		}
		release(item)
	}
	if getInt(coll, "Count") == 0 {
		return []map[string]any{{"result": "none", "approved": approved}}, false, nil
	}
	downloader, err := callObject(session, "CreateUpdateDownloader")
	if err != nil {
		return nil, false, err
	}
	defer release(downloader)
	if err := putObject(downloader, "Updates", coll); err != nil {
		return nil, false, err
	}
	if _, err := callObject(downloader, "Download"); err != nil {
		return nil, false, err
	}
	installer, err := callObject(session, "CreateUpdateInstaller")
	if err != nil {
		return nil, false, err
	}
	defer release(installer)
	if err := putObject(installer, "Updates", coll); err != nil {
		return nil, false, err
	}
	result, err := callObject(installer, "Install")
	if err != nil {
		return nil, false, err
	}
	defer release(result)
	code := getInt(result, "ResultCode")
	reboot := getBool(result, "RebootRequired")
	rows := []map[string]any{{"resultCode": code, "rebootRequired": reboot, "approved": approved}}
	if !WuaResultOK(code) {
		return rows, reboot, fmt.Errorf("windows update install failed with result code %d", code)
	}
	return rows, reboot, nil
}

func createUpdateColl() (*iDispatch, error) {
	var disp *iDispatch
	hr, _, _ := procCoCreate.Call(uintptr(unsafe.Pointer(&clsidUpdateColl)), 0, clsctxAll, uintptr(unsafe.Pointer(&iidIDispatch)), uintptr(unsafe.Pointer(&disp)))
	if hr != 0 || disp == nil {
		return nil, fmt.Errorf("windows update collection is unavailable")
	}
	return disp, nil
}

func callAdd(coll, item *iDispatch) error {
	id, err := dispid(coll, "Add")
	if err != nil {
		return err
	}
	arg := variantDispatch(item)
	var result variant
	if invoke(coll, id, dispatchMethod, []variant{arg}, &result) != 0 {
		return fmt.Errorf("windows update collection add failed")
	}
	return nil
}

func putObject(disp *iDispatch, name string, value *iDispatch) error {
	id, err := dispid(disp, name)
	if err != nil {
		return err
	}
	arg := variantDispatch(value)
	var result variant
	if invokeNamed(disp, id, dispatchPropertyPut, []variant{arg}, &result, true) != 0 {
		if invokeNamed(disp, id, dispatchPropertyPutRef, []variant{arg}, &result, true) != 0 {
			return fmt.Errorf("windows update property %s could not be set", name)
		}
	}
	return nil
}

func keys(wanted map[string]bool) []string {
	var out []string
	for key := range wanted {
		out = append(out, key)
	}
	return out
}

func createUpdateSession() (*iDispatch, error) {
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
	if disp == nil || disp.vtbl == nil || disp.vtbl.release == 0 {
		return
	}
	syscall.SyscallN(disp.vtbl.release, uintptr(unsafe.Pointer(disp)))
}

func dispid(disp *iDispatch, name string) (int32, error) {
	if disp == nil || disp.vtbl == nil || disp.vtbl.getIDsOfNames == 0 {
		return 0, fmt.Errorf("windows update member %s is unavailable", name)
	}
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
	obj := result.dispatch()
	if obj == nil {
		return nil, fmt.Errorf("windows update call %s returned no object", name)
	}
	return obj, nil
}

func callObjectArg(disp *iDispatch, name, arg string) (*iDispatch, error) {
	id, err := dispid(disp, name)
	if err != nil {
		return nil, err
	}
	value := variantBSTR(arg)
	var result variant
	hr := invoke(disp, id, dispatchMethod, []variant{value}, &result)
	sysFree(value.ptr())
	if hr != 0 {
		return nil, fmt.Errorf("windows update call %s failed", name)
	}
	obj := result.dispatch()
	if obj == nil {
		return nil, fmt.Errorf("windows update call %s returned no object", name)
	}
	return obj, nil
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
	obj := result.dispatch()
	if obj == nil {
		return nil, fmt.Errorf("windows update property %s returned no object", name)
	}
	return obj, nil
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
	return int(*(*int32)(unsafe.Pointer(&result.data[0])))
}

func getBool(disp *iDispatch, name string) bool {
	return getInt(disp, name) != 0
}

func callIndex(disp *iDispatch, index int) (*iDispatch, error) {
	id, err := dispid(disp, "Item")
	if err != nil {
		return nil, err
	}
	arg := variantI4(index)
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
	data      [2]uintptr
}

func (v variant) ptr() uintptr { return v.data[0] }

func (v variant) dispatch() *iDispatch {
	if v.ptr() == 0 {
		return nil
	}
	disp := (*iDispatch)(unsafe.Pointer(v.ptr()))
	if disp == nil || disp.vtbl == nil {
		return nil
	}
	return disp
}

func (v variant) string() string {
	if v.ptr() == 0 {
		return ""
	}
	n, _, _ := procSysLen.Call(v.ptr())
	if n == 0 {
		return ""
	}
	buf := unsafe.Slice((*uint16)(unsafe.Pointer(v.ptr())), n)
	return windows.UTF16ToString(buf)
}

func variantBSTR(value string) variant {
	var out variant
	out.vt = 8
	out.data[0] = sysAlloc(value)
	return out
}

func variantI4(value int) variant {
	var out variant
	out.vt = 3
	*(*int32)(unsafe.Pointer(&out.data[0])) = int32(value)
	return out
}

func variantDispatch(value *iDispatch) variant {
	var out variant
	out.vt = 9
	out.data[0] = uintptr(unsafe.Pointer(value))
	return out
}

func invoke(disp *iDispatch, id int32, flags uint16, args []variant, result *variant) uintptr {
	return invokeNamed(disp, id, flags, args, result, false)
}

func invokeNamed(disp *iDispatch, id int32, flags uint16, args []variant, result *variant, propertyPut bool) uintptr {
	if disp == nil || disp.vtbl == nil || disp.vtbl.invoke == 0 {
		return 0x80004003 // E_POINTER
	}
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
	if propertyPut {
		named := int32(-3) // DISPID_PROPERTYPUT
		params.rgdispidNamedArgs = uintptr(unsafe.Pointer(&named))
		params.cNamedArgs = 1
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
