//go:build windows

package tray

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/ipc"
)

const appUserModelID = AppUserModelID

var (
	shell32                            = windows.NewLazySystemDLL("shell32.dll")
	combase                            = windows.NewLazySystemDLL("combase.dll")
	procSetCurrentProcessExplicitAUMID = shell32.NewProc("SetCurrentProcessExplicitAppUserModelID")
	procRoInitialize                   = combase.NewProc("RoInitialize")
	procRoActivateInstance             = combase.NewProc("RoActivateInstance")
	procRoGetActivationFactory         = combase.NewProc("RoGetActivationFactory")
	procWindowsCreateString            = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString            = combase.NewProc("WindowsDeleteString")
	toastReady                         bool
	toastOnce                          sync.Once
	toastJobs                          chan toastJob
)

type toastJob struct {
	xml    string
	result chan error
}

var (
	iidToastManagerStatics = windows.GUID{Data1: 0x50AC103F, Data2: 0xD235, Data3: 0x4598, Data4: [8]byte{0xBB, 0xEF, 0x98, 0xFE, 0x4D, 0x1A, 0x3A, 0xD4}}
	iidToastFactory        = windows.GUID{Data1: 0x04124B20, Data2: 0x82C6, Data3: 0x4229, Data4: [8]byte{0xB1, 0x09, 0xFD, 0x9E, 0xD4, 0x66, 0x2B, 0x53}}
	iidXmlDocumentIO       = windows.GUID{Data1: 0x6CD0E74E, Data2: 0xEE65, Data3: 0x4489, Data4: [8]byte{0x9E, 0xBF, 0xCA, 0x43, 0xE8, 0x7B, 0xA6, 0x37}}
)

func InitToastRuntime() { startToastWorker() }

func startToastWorker() {
	toastOnce.Do(func() {
		id, _ := windows.UTF16PtrFromString(appUserModelID)
		_, _, _ = procSetCurrentProcessExplicitAUMID.Call(uintptr(unsafe.Pointer(id)))
		toastJobs = make(chan toastJob)
		ready := make(chan struct{})
		go toastWorker(ready)
		<-ready
	})
}

// toastWorker owns WinRT toast COM on a dedicated MTA thread so the tray UI
// thread can stay STA for WebView2.
func toastWorker(ready chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, _, _ = procRoInitialize.Call(1) // RO_INIT_MULTITHREADED
	toastReady = true
	close(ready)
	for job := range toastJobs {
		job.result <- showWinRTToast(job.xml)
	}
}

// ShowBlockedToast raises a native Windows toast with a Request exception action.
// The toast XML uses only escaped text; no shell command is interpolated.
func ShowBlockedToast(title, body string, event ipc.TrayEvent) error {
	startToastWorker()
	result := make(chan error, 1)
	toastJobs <- toastJob{xml: toastXML(title, body, event), result: result}
	select {
	case err := <-result:
		return err
	case <-time.After(8 * time.Second):
		return fmt.Errorf("toast worker timed out")
	}
}

func toastXML(title, body string, event ipc.TrayEvent) string {
	launch := xmlEscape(BuildRequestURI(event))
	return `<toast launch="` + launch + `" activationType="protocol">` +
		`<visual><binding template="ToastGeneric">` +
		`<text>` + xmlEscape(title) + `</text>` +
		`<text>` + xmlEscape(body) + `</text>` +
		`</binding></visual>` +
		`<actions><action content="Request exception" arguments="` + launch + `" activationType="protocol"/></actions>` +
		`</toast>`
}

func xmlEscape(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return replacer.Replace(value)
}

func showWinRTToast(xml string) error {
	doc, err := activateInstance("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return err
	}
	defer release(doc)
	xmlIO, err := queryInterface(doc, iidXmlDocumentIO)
	if err != nil {
		return err
	}
	defer release(xmlIO)
	if err := loadXml(xmlIO, xml); err != nil {
		return err
	}
	statics, err := activationFactory("Windows.UI.Notifications.ToastNotificationManager", iidToastManagerStatics)
	if err != nil {
		return err
	}
	defer release(statics)
	notifier, err := createToastNotifier(statics, appUserModelID)
	if err != nil {
		return err
	}
	defer release(notifier)
	factory, err := activationFactory("Windows.UI.Notifications.ToastNotification", iidToastFactory)
	if err != nil {
		return err
	}
	defer release(factory)
	toast, err := createToastNotification(factory, doc)
	if err != nil {
		return err
	}
	defer release(toast)
	return showToast(notifier, toast)
}

func activateInstance(class string) (uintptr, error) {
	hstring, err := newHString(class)
	if err != nil {
		return 0, err
	}
	defer deleteHString(hstring)
	var inspectable uintptr
	hr, _, _ := procRoActivateInstance.Call(hstring, uintptr(unsafe.Pointer(&inspectable)))
	if hr != 0 || inspectable == 0 {
		return 0, fmt.Errorf("RoActivateInstance failed")
	}
	return inspectable, nil
}

func activationFactory(class string, iid windows.GUID) (uintptr, error) {
	hstring, err := newHString(class)
	if err != nil {
		return 0, err
	}
	defer deleteHString(hstring)
	var factory uintptr
	hr, _, _ := procRoGetActivationFactory.Call(hstring, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&factory)))
	if hr != 0 || factory == 0 {
		return 0, fmt.Errorf("RoGetActivationFactory failed")
	}
	return factory, nil
}

func queryInterface(obj uintptr, iid windows.GUID) (uintptr, error) {
	var out uintptr
	hr := syscallN(vtable(obj, 0), obj, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&out)))
	if hr != 0 || out == 0 {
		return 0, fmt.Errorf("QueryInterface failed")
	}
	return out, nil
}

func loadXml(xmlIO uintptr, xml string) error {
	hstring, err := newHString(xml)
	if err != nil {
		return err
	}
	defer deleteHString(hstring)
	hr := syscallN(vtable(xmlIO, 6), xmlIO, hstring)
	if hr != 0 {
		return fmt.Errorf("LoadXml failed")
	}
	return nil
}

func createToastNotifier(statics uintptr, aumid string) (uintptr, error) {
	hstring, err := newHString(aumid)
	if err != nil {
		return 0, err
	}
	defer deleteHString(hstring)
	var notifier uintptr
	hr := syscallN(vtable(statics, 7), statics, hstring, uintptr(unsafe.Pointer(&notifier)))
	if hr != 0 || notifier == 0 {
		hr = syscallN(vtable(statics, 6), statics, uintptr(unsafe.Pointer(&notifier)))
	}
	if hr != 0 || notifier == 0 {
		return 0, fmt.Errorf("CreateToastNotifier failed")
	}
	return notifier, nil
}

func createToastNotification(factory, doc uintptr) (uintptr, error) {
	var toast uintptr
	hr := syscallN(vtable(factory, 6), factory, doc, uintptr(unsafe.Pointer(&toast)))
	if hr != 0 || toast == 0 {
		return 0, fmt.Errorf("CreateToastNotification failed")
	}
	return toast, nil
}

func showToast(notifier, toast uintptr) error {
	hr := syscallN(vtable(notifier, 6), notifier, toast)
	if hr != 0 {
		return fmt.Errorf("ToastNotifier.Show failed")
	}
	return nil
}

func vtable(obj uintptr, slot int) uintptr {
	table := *(*uintptr)(unsafe.Pointer(obj))
	return *(*uintptr)(unsafe.Pointer(table + uintptr(slot)*unsafe.Sizeof(uintptr(0))))
}

func syscallN(fn uintptr, args ...uintptr) uintptr {
	hr, _, _ := syscall.SyscallN(fn, args...)
	return hr
}

func newHString(value string) (uintptr, error) {
	utf16, err := windows.UTF16FromString(value)
	if err != nil {
		return 0, err
	}
	var hstring uintptr
	hr, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)-1), uintptr(unsafe.Pointer(&hstring)))
	if hr != 0 {
		return 0, fmt.Errorf("WindowsCreateString failed")
	}
	return hstring, nil
}

func deleteHString(hstring uintptr) {
	if hstring != 0 {
		_, _, _ = procWindowsDeleteString.Call(hstring)
	}
}

func release(obj uintptr) {
	if obj == 0 {
		return
	}
	_ = syscallN(vtable(obj, 2), obj)
}
