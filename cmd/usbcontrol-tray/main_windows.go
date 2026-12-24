//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/tray"
)

const (
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmCommand      = 0x0111
	wmApp          = 0x8000
	wmTray         = wmApp + 1
	wmLButtonUp    = 0x0202
	wmRButtonUp    = 0x0205
	nifMessage     = 0x0001
	nifIcon        = 0x0002
	nifTip         = 0x0004
	nimAdd         = 0
	nimModify      = 1
	nimDelete      = 2
	mfString       = 0
	mfSeparator    = 0x0800
	tpmRightAlign  = 0x0008
	tpmBottomAlign = 0x0020
	idStatus       = 1001
	idConsole      = 1002
	idRequest      = 1003
	idUnlock       = 1004
	idSync         = 1005
	idExit         = 1006
)

var (
	user32     = windows.NewLazySystemDLL("user32.dll")
	shell32    = windows.NewLazySystemDLL("shell32.dll")
	kernel     = windows.NewLazySystemDLL("kernel32.dll")
	hwnd       uintptr
	icon       uintptr
	nid        notifyIconData
	wndProcRef = syscall.NewCallback(wndproc)
)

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

func runTray() {
	runtime.LockOSThread()
	if !acquireTrayMutex() {
		return
	}
	instance := call(kernel, "GetModuleHandleW", 0)
	icon = call(user32, "LoadImageW", instance, 2, 1, 16, 16, 0)
	if icon == 0 {
		icon = call(user32, "LoadIconW", 0, 32512)
	}
	className := w("PortCrestTrayWindow")
	wc := wndClass{instance: instance, wndProc: wndProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), icon: icon, smallIcon: icon, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		// A previous instance may already own the class. Keep going so this process can still host the icon.
	}
	hwnd = call(user32, "CreateWindowExW", 0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(w("PortCrest"))), 0, 0, 0, 0, 0, 0, 0, instance, 0)
	if hwnd == 0 {
		return
	}
	addIcon()
	go poll()
	var m message
	for int32(call(user32, "GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0)) > 0 {
		call(user32, "TranslateMessage", uintptr(unsafe.Pointer(&m)))
		call(user32, "DispatchMessageW", uintptr(unsafe.Pointer(&m)))
	}
	nid.flags = nifMessage
	call(shell32, "Shell_NotifyIconW", nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func addIcon() {
	nid = notifyIconData{hwnd: hwnd, id: 1, flags: nifMessage | nifIcon | nifTip, callbackMessage: wmTray, icon: icon}
	nid.size = uint32(unsafe.Sizeof(nid))
	copyTip("PortCrest · starting")
	call(shell32, "Shell_NotifyIconW", nimAdd, uintptr(unsafe.Pointer(&nid)))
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
	return tray.FromResponse(resp, err, console)
}

func poll() {
	wait := 2 * time.Second
	failures := 0
	for {
		view := currentView()
		if view.Connected {
			failures = 0
			wait = 5 * time.Second
		} else {
			failures++
			if failures > 1 {
				view = tray.OfflineView(view.Console, false)
			}
			wait = tray.NextBackoff(wait)
		}
		copyTip(view.Tooltip)
		nid.flags = nifMessage | nifIcon | nifTip
		if call(shell32, "Shell_NotifyIconW", nimModify, uintptr(unsafe.Pointer(&nid))) == 0 {
			addIcon()
		}
		time.Sleep(wait)
	}
}

func wndproc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch lp {
		case wmLButtonUp:
			showStatus()
		case wmRButtonUp:
			showMenu()
		}
		return 0
	case wmCommand:
		switch wp & 0xffff {
		case idStatus:
			showStatus()
		case idConsole:
			openConsole()
		case idRequest:
			requestAccess()
		case idUnlock:
			checkUnlock()
		case idSync:
			syncPolicy()
		case idExit:
			call(user32, "DestroyWindow", h)
		}
		return 0
	case wmClose:
		call(user32, "DestroyWindow", h)
		return 0
	case wmDestroy:
		call(user32, "PostQuitMessage", 0)
		return 0
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}

func showMenu() {
	menu := call(user32, "CreatePopupMenu")
	appendMenu(menu, mfString, idStatus, "Status details")
	appendMenu(menu, mfString, idConsole, "Open console")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, idRequest, "Request unlock")
	appendMenu(menu, mfString, idUnlock, "Check unlock status")
	appendMenu(menu, mfString, idSync, "Sync policy now")
	appendMenu(menu, mfSeparator, 0, "")
	appendMenu(menu, mfString, idExit, "Exit tray")
	var pt point
	call(user32, "GetCursorPos", uintptr(unsafe.Pointer(&pt)))
	call(user32, "SetForegroundWindow", hwnd)
	call(user32, "TrackPopupMenu", menu, tpmRightAlign|tpmBottomAlign, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	call(user32, "DestroyMenu", menu)
}

func appendMenu(menu uintptr, flags, id uintptr, text string) {
	if flags == mfSeparator {
		call(user32, "AppendMenuW", menu, flags, 0, 0)
		return
	}
	call(user32, "AppendMenuW", menu, flags, id, uintptr(unsafe.Pointer(w(text))))
}

func showStatus() {
	view := currentView()
	modal(view.Detail)
}

func openConsole() {
	view := currentView()
	url := strings.TrimSpace(view.Console)
	if url == "" {
		modal("No console URL is configured on this computer.")
		return
	}
	call(shell32, "ShellExecuteW", hwnd, uintptr(unsafe.Pointer(w("open"))), uintptr(unsafe.Pointer(w(url))), 0, 0, 1)
}

func requestAccess() {
	_, err := ipc.Call("", ipc.Request{Op: "request", Reason: "Requested from the PortCrest tray", Minutes: 60, ClassName: "storage", Name: "USB storage"})
	if err != nil {
		modal("Could not submit an unlock request: " + err.Error())
		return
	}
	modal("Unlock request submitted. An administrator can approve it in the console.")
}

func checkUnlock() {
	view := currentView()
	if !view.Connected {
		modal(view.Detail)
		return
	}
	if view.Scan != "" {
		modal("Current status\n" + view.Detail)
		return
	}
	modal("No unlock is waiting on this computer.\n\n" + view.Detail)
}

func syncPolicy() {
	resp, err := ipc.Call("", ipc.Request{Op: "sync"})
	if err != nil {
		modal("Policy sync failed: " + err.Error())
		return
	}
	if resp.Detail != "" {
		modal(resp.Detail)
		return
	}
	modal("Policy sync requested.")
}

func modal(text string) {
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
