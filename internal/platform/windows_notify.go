//go:build windows

package platform

import (
	"context"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type point struct{ X, Y int32 }

type message struct {
	Hwnd    uintptr
	Message uint32
	Wparam  uintptr
	Lparam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

func watchDeviceChanges(ctx context.Context, wake chan<- struct{}) error {
	// The window and its message pump share one thread. A message-only window does not receive WM_DEVICECHANGE.
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer func() {
			_ = recover()
		}()
		pumpDeviceWindow(ctx, wake)
	}()
	return nil
}

func pumpDeviceWindow(ctx context.Context, wake chan<- struct{}) {
	className, err := windows.UTF16PtrFromString("UsbControlAgentNotify")
	if err != nil {
		return
	}
	callback := windows.NewCallback(func(hwnd, msg, wparam, lparam uintptr) uintptr {
		if msg == 0x0219 || msg == 0x02B1 {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
		return ret
	})
	class := wndClassEx{WndProc: callback, ClassName: className}
	class.Size = uint32(unsafe.Sizeof(class))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&class)))
	title, _ := windows.UTF16PtrFromString("USB Control")
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)), 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if hwnd == 0 {
		return
	}
	registerUSBNotification(hwnd)
	wts := windows.NewLazySystemDLL("wtsapi32.dll")
	registerSession := wts.NewProc("WTSRegisterSessionNotification")
	registerSession.Call(hwnd, 0)
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	threadID, _, _ := kernel.NewProc("GetCurrentThreadId").Call()
	postThread := kernel.NewProc("PostThreadMessageW")
	go func() {
		defer func() { _ = recover() }()
		<-ctx.Done()
		postThread.Call(threadID, 0x0012, 0, 0)
	}()
	var msg message
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			procDestroyWindow.Call(hwnd)
			return
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func registerUSBNotification(hwnd uintptr) {
	type broadcast struct {
		Size       uint32
		DeviceType uint32
		Reserved   uint32
		ClassGuid  windows.GUID
		Name       uint16
	}
	filter := broadcast{
		DeviceType: 5,
		ClassGuid: windows.GUID{
			Data1: 0xA5DCBF10, Data2: 0x6530, Data3: 0x11D2,
			Data4: [8]byte{0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED},
		},
	}
	filter.Size = uint32(unsafe.Sizeof(filter))
	user32.NewProc("RegisterDeviceNotificationW").Call(hwnd, uintptr(unsafe.Pointer(&filter)), 0)
}
