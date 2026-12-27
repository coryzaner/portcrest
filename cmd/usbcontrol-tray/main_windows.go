//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/logfile"
	"usbcontrol.dev/agent/internal/tray"
)

var trayLog *logfile.Logger

const (
	wmDestroy           = 0x0002
	wmClose             = 0x0010
	wmCommand           = 0x0111
	wmApp               = 0x8000
	wmTray              = wmApp + 1
	wmRefresh           = wmApp + 2
	wmRequestException  = wmApp + 3
	wmLButtonUp         = 0x0202
	wmRButtonUp         = 0x0205
	nifMessage          = 0x0001
	nifIcon             = 0x0002
	nifTip              = 0x0004
	nifInfo             = 0x0010
	niifWarning         = 0x0002
	ninBalloonUserClick = 0x0405
	nimAdd              = 0
	nimModify           = 1
	nimDelete           = 2
	mfString            = 0
	mfSeparator         = 0x0800
	tpmRight            = 0x0008
	tpmBottom           = 0x0020
	idOpen              = 1001
	idConsole           = 1002
	idRequest           = 1003
	idUnlock            = 1004
	idSync              = 1005
	idExit              = 1006
	idRebootNow         = 1007
	idSnooze1h          = 1008
	idSnooze4h          = 1009
	idRestartService    = 1010
	idRestartApp        = 1011
)

var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	shell32          = windows.NewLazySystemDLL("shell32.dll")
	kernel           = windows.NewLazySystemDLL("kernel32.dll")
	gdi32            = windows.NewLazySystemDLL("gdi32.dll")
	ole32            = windows.NewLazySystemDLL("ole32.dll")
	hwnd             uintptr
	icon             uintptr
	iconSmall        uintptr
	nid              notifyIconData
	wndProcRef       = syscall.NewCallback(wndproc)
	latestMu         sync.Mutex
	latest           tray.View
	lastBlockKey     string
	encryptionPrompt bool
	toastGate        = tray.NewToastGate(45 * time.Second)
	pendingMu        sync.Mutex
	pendingRequest   ipc.TrayEvent
)

func setPendingRequest(event ipc.TrayEvent) {
	pendingMu.Lock()
	pendingRequest = event
	pendingMu.Unlock()
}

func getPendingRequest() ipc.TrayEvent {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	return pendingRequest
}

func latestView() tray.View {
	latestMu.Lock()
	defer latestMu.Unlock()
	return latest
}

func storeLatest(view tray.View) {
	latestMu.Lock()
	latest = view
	latestMu.Unlock()
}

type point struct{ x, y int32 }
type message struct {
	hwnd           uintptr
	msg            uint32
	wparam, lparam uintptr
	time           uint32
	pt             point
	private        uint32
}
type wndClass struct {
	size, style                        uint32
	wndProc                            uintptr
	cbClsExtra, cbWndExtra             int32
	instance, icon, cursor, background uintptr
	menu, class                        *uint16
	smallIcon                          uintptr
}
type notifyIconData struct {
	size                       uint32
	hwnd                       uintptr
	id, flags, callbackMessage uint32
	icon                       uintptr
	tip                        [128]uint16
	state, stateMask           uint32
	info                       [256]uint16
	version                    uint32
	infoTitle                  [64]uint16
	infoFlags                  uint32
	guid                       windows.GUID
	balloonIcon                uintptr
}

func w(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func call(d *windows.LazyDLL, name string, args ...uintptr) uintptr {
	a, _, _ := d.NewProc(name).Call(args...)
	return a
}
func ptr(p *uint16) uintptr { return uintptr(unsafe.Pointer(p)) }

const (
	coinitApartmentThreaded = 0x2
	rpcEChangedMode         = 0x80010106
)

func initMainUIThreadSTA() {
	hr, _, _ := ole32.NewProc("CoInitializeEx").Call(0, coinitApartmentThreaded)
	switch hr {
	case 0, 1: // S_OK, S_FALSE
		logTray("main UI thread initialized as STA")
	case rpcEChangedMode:
		logTray("main UI thread COM apartment is already MTA; WebView2 requires STA")
	default:
		if hr != 0 {
			logTray("CoInitializeEx STA failed: 0x%x", hr)
		}
	}
}

func runTray() {
	runtime.LockOSThread()
	if wantsRestartService() {
		runRestartServiceHelper()
		return
	}
	applyLaunchPrefill()
	if !acquireTrayMutex() {
		if wantsRequestException() {
			signalExistingTray()
		}
		return
	}
	instance := call(kernel, "GetModuleHandleW", 0)
	icon = loadBrandIcon(instance, 32)
	iconSmall = loadBrandIcon(instance, 16)
	if iconSmall == 0 {
		iconSmall = icon
	}
	className := w("PortCrestTrayWindow")
	wc := wndClass{instance: instance, wndProc: wndProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), icon: icon, smallIcon: iconSmall, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		// A previous instance may already own the class. Keep going so this process can still host the icon.
	}
	hwnd = call(user32, "CreateWindowExW", 0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(w("PortCrest"))), 0, 0, 0, 0, 0, 0, 0, instance, 0)
	if hwnd == 0 {
		return
	}
	if logger, err := logfile.Open(logfile.TrayLogPath(), logfile.DefaultMaxBytes, logfile.DefaultKeep); err == nil {
		trayLog = logger
		defer logger.Close()
		trayLog.Write("tray started")
	}
	initMainUIThreadSTA()
	if err := tray.RegisterDesktopIntegration(); err != nil {
		logTray("desktop integration failed: %s", err.Error())
	}
	tray.InitToastRuntime()
	createMainWindow(instance)
	addIcon()
	if wantsRequestException() {
		showMainWindow()
		openRequestForPending()
	}
	go poll()
	var m message
	for int32(call(user32, "GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0)) > 0 {
		call(user32, "TranslateMessage", uintptr(unsafe.Pointer(&m)))
		call(user32, "DispatchMessageW", uintptr(unsafe.Pointer(&m)))
	}
	nid.flags = nifMessage
	call(shell32, "Shell_NotifyIconW", nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func loadBrandIcon(instance uintptr, size int) uintptr {
	for _, id := range []uintptr{1, 2} {
		if handle := call(user32, "LoadImageW", instance, id, 1, uintptr(size), uintptr(size), 0); handle != 0 {
			return handle
		}
	}
	return call(user32, "LoadIconW", 0, 32512)
}

func addIcon() {
	nid = notifyIconData{hwnd: hwnd, id: 1, flags: nifMessage | nifIcon | nifTip, callbackMessage: wmTray, icon: iconSmall}
	nid.size = uint32(unsafe.Sizeof(nid))
	copyTip("PortCrest · starting")
	call(shell32, "Shell_NotifyIconW", nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func notifyBlocked(view tray.View) {
	event, ok := tray.LatestBlock(view.Events)
	if !ok {
		return
	}
	if !toastGate.Allow(event, time.Now()) {
		return
	}
	lastBlockKey = tray.BlockKey(event)
	setPendingRequest(event)
	title, detail := tray.BlockNotice(event)
	encryptionPrompt = tray.EncryptionRestricted(event.Reason)
	body := detail + ". Click to request access."
	if encryptionPrompt {
		body = detail + " Click to open BitLocker To Go."
	} else {
		body = tray.FriendlyEventName(event) + " · " + detail + ". Request exception"
	}
	toastErr := tray.ShowBlockedToast(title, body, event)
	if toastErr != nil || !tray.ToastDeliveryReady() {
		copyInfo(title, body)
		nid.flags = nifMessage | nifIcon | nifTip | nifInfo
		nid.infoFlags = niifWarning
		call(shell32, "Shell_NotifyIconW", nimModify, uintptr(unsafe.Pointer(&nid)))
	}
}

var lastRebootNotice bool

func notifyReboot(view tray.View) {
	if !view.RebootRequired {
		lastRebootNotice = false
		return
	}
	if lastRebootNotice {
		return
	}
	lastRebootNotice = true
	detail := view.RebootDetail
	if detail == "" {
		detail = "A patch finished and this computer needs a restart."
	}
	copyInfo("Restart required", detail+" Use the tray menu to restart now or snooze.")
	nid.flags = nifMessage | nifIcon | nifTip | nifInfo
	nid.infoFlags = niifWarning
	call(shell32, "Shell_NotifyIconW", nimModify, uintptr(unsafe.Pointer(&nid)))
}

func copyInfo(title, text string) {
	titleUTF, _ := windows.UTF16FromString(title)
	textUTF, _ := windows.UTF16FromString(text)
	for i := range nid.infoTitle {
		nid.infoTitle[i] = 0
	}
	for i := range nid.info {
		nid.info[i] = 0
	}
	copy(nid.infoTitle[:], titleUTF)
	copy(nid.info[:], textUTF)
}

func copyTip(text string) {
	tip, _ := windows.UTF16FromString(text)
	for i := range nid.tip {
		nid.tip[i] = 0
	}
	copy(nid.tip[:], tip)
}

func currentView() tray.View {
	resp, err := ipc.Call("", ipc.Request{Op: "status"})
	console := resp.ConsoleURL
	if console == "" {
		console = readConsoleURL()
	}
	view := tray.ResolvePoll(latestView(), resp, err, console)
	if err != nil {
		logTray("local pipe status failed: %s", err.Error())
	}
	return view
}

func logTray(format string, args ...any) {
	if trayLog != nil {
		trayLog.Printf(format, args...)
	}
}

func poll() {
	defer func() {
		if recovered := recover(); recovered != nil {
			logTray("panic in tray poll: %v", recovered)
		}
	}()
	wait := 2 * time.Second
	failures := 0
	var reconnect tray.ReconnectState
	wasConnected := false
	for {
		resp, err := ipc.Call("", ipc.Request{Op: "status"})
		console := resp.ConsoleURL
		if console == "" {
			console = readConsoleURL()
		}
		view := tray.ResolvePoll(latestView(), resp, err, console)
		ok := err == nil && resp.OK
		showBanner := reconnect.Observe(ok)
		if ok {
			if !wasConnected {
				logTray("local pipe connected")
			}
			wasConnected = true
			failures = 0
			wait = 5 * time.Second
			view.Reconnecting = false
		} else {
			failures++
			if err != nil {
				logTray("local pipe reconnect failed (%d): %s", failures, err.Error())
			} else if resp.Error != "" {
				logTray("local pipe status refused (%d): %s", failures, resp.Error)
			} else {
				logTray("local pipe reconnect failed (%d)", failures)
			}
			view.Reconnecting = showBanner
			if failures > 2 && !view.Enrolled {
				view = tray.OfflineView(view.Console, false)
				view.Reconnecting = showBanner
			}
			wait = tray.NextBackoff(wait)
			wasConnected = false
		}
		storeLatest(view)
		copyTip(view.Tooltip)
		nid.flags = nifMessage | nifIcon | nifTip
		nid.icon = iconSmall
		if call(shell32, "Shell_NotifyIconW", nimModify, uintptr(unsafe.Pointer(&nid))) == 0 {
			addIcon()
		}
		notifyBlocked(view)
		notifyReboot(view)
		if mainHwnd != 0 {
			call(user32, "PostMessageW", mainHwnd, wmRefresh, 0, 0)
		}
		time.Sleep(wait)
	}
}

func wndproc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch lp {
		case wmLButtonUp:
			showMainWindow()
		case wmRButtonUp:
			showMenu()
		case ninBalloonUserClick:
			if encryptionPrompt {
				openBitLockerToGo()
				encryptionPrompt = false
				return 0
			}
			showMainWindow()
			openRequestForPending()
		}
		return 0
	case wmRequestException:
		showMainWindow()
		openRequestForPending()
		return 0
	case wmCommand:
		switch wp & 0xffff {
		case idOpen:
			showMainWindow()
		case idConsole:
			openConsole()
		case idRequest:
			showMainWindow()
			focusRequest()
		case idUnlock:
			showMainWindow()
			focusUnlock()
		case idSync:
			syncPolicy()
		case idRebootNow:
			_, _ = ipc.Call("", ipc.Request{Op: "reboot-now"})
		case idSnooze1h:
			_, _ = ipc.Call("", ipc.Request{Op: "reboot-snooze", Hours: 1})
		case idSnooze4h:
			_, _ = ipc.Call("", ipc.Request{Op: "reboot-snooze", Hours: 4})
		case idRestartService:
			result := restartServiceFromTray("")
			if result.Error != "" {
				banner(result.Error)
			} else {
				banner(result.Detail)
			}
		case idRestartApp:
			result := restartAppFromTray()
			if result.Error != "" {
				banner(result.Error)
			}
		case idExit:
			hideTrayToBackground()
		}
		return 0
	case wmClose:
		hideTrayToBackground()
		return 0
	case wmDestroy:
		call(user32, "PostQuitMessage", 0)
		return 0
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}

func showMenu() {
	menu := call(user32, "CreatePopupMenu")
	view := latestView()
	posture := tray.MenuPosture(view.DryRun, view.DefaultPosture)
	online := view.Connected && !strings.Contains(strings.ToLower(view.SyncStatus), "offline")
	lastSync, _ := time.Parse(time.RFC3339, view.LastSyncAt)
	syncLine := tray.MenuSync(online, view.SyncStatus, lastSync, time.Now(), view.QueueEvents, view.QueueRequests)
	appendMenu(menu, mfString, idOpen, "Open PortCrest")
	appendMenu(menu, mfString, idConsole, "Open console")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString|0x0003, 0, posture)
	appendMenu(menu, mfString|0x0003, 0, syncLine)
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, idRequest, "Request USB access")
	appendMenu(menu, mfString, idUnlock, "Enter offline unlock code")
	appendMenu(menu, mfString, idSync, "Sync policy now")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, idRestartService, "Restart Service")
	appendMenu(menu, mfString, idRestartApp, "Restart App")
	if latestView().RebootRequired {
		appendMenu(menu, mfSeparator, 0, "")
		appendMenu(menu, mfString, idRebootNow, "Restart now")
		appendMenu(menu, mfString, idSnooze1h, "Snooze restart 1 hour")
		appendMenu(menu, mfString, idSnooze4h, "Snooze restart 4 hours")
	}
	var pt point
	call(user32, "GetCursorPos", uintptr(unsafe.Pointer(&pt)))
	call(user32, "SetForegroundWindow", hwnd)
	call(user32, "TrackPopupMenu", menu, tpmRight|tpmBottom, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	call(user32, "DestroyMenu", menu)
}

func appendMenu(menu uintptr, flags, id uintptr, text string) {
	if flags == mfSeparator {
		call(user32, "AppendMenuW", menu, flags, 0, 0)
		return
	}
	call(user32, "AppendMenuW", menu, flags, id, uintptr(unsafe.Pointer(w(text))))
}

func hideTrayToBackground() {
	if mainHwnd != 0 {
		call(user32, "ShowWindow", mainHwnd, 0)
	}
}

func openConsole() {
	view := latestView()
	if view.Console == "" {
		view = currentView()
	}
	url := strings.TrimSpace(view.Console)
	if url == "" {
		banner("No console URL is configured on this computer.")
		return
	}
	call(shell32, "ShellExecuteW", hwnd, uintptr(unsafe.Pointer(w("open"))), uintptr(unsafe.Pointer(w(url))), 0, 0, 1)
}

func syncPolicy() {
	resp, err := ipc.Call("", ipc.Request{Op: "sync"})
	if err != nil {
		banner("Policy sync failed: " + err.Error())
		refreshMain()
		return
	}
	if resp.Detail != "" {
		banner(resp.Detail)
	} else {
		banner("Policy sync requested.")
	}
	refreshMain()
}

func banner(text string) {
	if mainHwnd != 0 {
		setBanner(text)
		if call(user32, "IsWindowVisible", mainHwnd) != 0 {
			refreshMain()
		}
		return
	}
	call(user32, "MessageBoxW", hwnd, uintptr(unsafe.Pointer(w(text))), uintptr(unsafe.Pointer(w("PortCrest"))), 0x40)
}

var trayMutex uintptr

func acquireTrayMutex() bool {
	var session uint32
	pid := uint32(call(kernel, "GetCurrentProcessId"))
	_ = windows.ProcessIdToSessionId(pid, &session)
	name := w("Local\\PortCrestTray-" + itoa(session))
	handle, _, err := kernel.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(name)))
	if handle == 0 {
		return true
	}
	trayMutex = handle
	if errno, ok := err.(syscall.Errno); ok && errno == 183 { // ERROR_ALREADY_EXISTS
		return false
	}
	return true
}

func itoa(value uint32) string {
	if value == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}

func wantsRequestException() bool {
	if _, err := launchPrefill(); err == nil {
		return true
	}
	for _, arg := range os.Args[1:] {
		if strings.Contains(strings.ToLower(arg), "request-exception") {
			return true
		}
	}
	return false
}

func launchPrefill() (tray.RequestPrefill, error) {
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(arg)), "portcrest:") {
			return tray.ParseRequestURI(arg)
		}
	}
	return tray.RequestPrefill{}, errString("no request link")
}

func applyLaunchPrefill() {
	prefill, err := launchPrefill()
	if err != nil {
		return
	}
	setPendingRequest(ipc.TrayEvent{
		VendorID: prefill.VendorID, ProductID: prefill.ProductID, Serial: prefill.Serial,
		Class: prefill.Class, Name: prefill.Name,
	})
	_ = writePendingPrefill(prefill)
}

func signalExistingTray() {
	applyLaunchPrefill()
	found := call(user32, "FindWindowW", uintptr(unsafe.Pointer(w("PortCrestTrayWindow"))), 0)
	if found != 0 {
		call(user32, "PostMessageW", found, wmRequestException, 0, 0)
	}
}

func pendingPrefillPath() string {
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		return filepath.Join(local, "PortCrest", "pending-request.json")
	}
	return filepath.Join(os.TempDir(), "portcrest-pending-request.json")
}

func writePendingPrefill(prefill tray.RequestPrefill) error {
	path := pendingPrefillPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(prefill)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func readPendingPrefill() (ipc.TrayEvent, bool) {
	raw, err := os.ReadFile(pendingPrefillPath())
	if err != nil {
		return ipc.TrayEvent{}, false
	}
	_ = os.Remove(pendingPrefillPath())
	var prefill tray.RequestPrefill
	if json.Unmarshal(raw, &prefill) != nil {
		return ipc.TrayEvent{}, false
	}
	if prefill.VendorID == "" || prefill.ProductID == "" {
		return ipc.TrayEvent{}, false
	}
	return ipc.TrayEvent{VendorID: prefill.VendorID, ProductID: prefill.ProductID, Serial: prefill.Serial, Class: prefill.Class, Name: prefill.Name}, true
}

func openBitLockerToGo() {
	// Fixed Windows UI. No user-controlled strings are passed to the shell.
	control, _ := windows.UTF16PtrFromString("control.exe")
	args, _ := windows.UTF16PtrFromString("/name Microsoft.BitLockerDriveEncryption")
	_, _, _ = shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(w("open"))), uintptr(unsafe.Pointer(control)), uintptr(unsafe.Pointer(args)), 0, 1)
}

func readConsoleURL() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(programData, "USB Control", "tray.json"))
	if err != nil {
		return ""
	}
	var cfg struct {
		ConsoleURL string `json:"consoleUrl"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return ""
	}
	return strings.TrimSpace(cfg.ConsoleURL)
}
