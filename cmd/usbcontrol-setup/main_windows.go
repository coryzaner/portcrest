//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/brand"
)

var (
	u                                                                = windows.NewLazySystemDLL("user32.dll")
	g                                                                = windows.NewLazySystemDLL("gdi32.dll")
	k                                                                = windows.NewLazySystemDLL("kernel32.dll")
	comdlg                                                           = windows.NewLazySystemDLL("comdlg32.dll")
	shell                                                            = windows.NewLazySystemDLL("shell32.dll")
	primary, server, token, ca, result, start, browse                uintptr
	bodyFont, titleFont, smallFont, bgBrush, accentBrush, whiteBrush uintptr
	titleLabel, subLabel, safetyLabel                                uintptr
	busy                                                             bool
	finished                                                         = make(chan string, 1)
)

const (
	wmCommand = 0x111
	wmDone    = 0x8001
	wmClose   = 0x10
	wmDestroy = 2
	wsChild   = 0x40000000
	wsVisible = 0x10000000
	wsTabstop = 0x10000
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
type openFileName struct {
	size                         uint32
	owner, instance              uintptr
	filter, customFilter         *uint16
	maxCustomFilter, filterIndex uint32
	file                         *uint16
	maxFile                      uint32
	fileTitle                    *uint16
	maxFileTitle                 uint32
	initialDir, title            *uint16
	flags                        uint32
	fileOffset, fileExtension    uint16
	defExt                       *uint16
	custData, hook               uintptr
	templateName                 *uint16
	reserved                     uintptr
	reserved2, flagsEx           uint32
}

func w(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func call(d *windows.LazyDLL, name string, args ...uintptr) uintptr {
	a, _, _ := d.NewProc(name).Call(args...)
	return a
}
func ptr(p *uint16) uintptr   { return uintptr(unsafe.Pointer(p)) }
func set(h uintptr, s string) { call(u, "SetWindowTextW", h, ptr(w(s))) }
func get(h uintptr) string {
	n := call(u, "GetWindowTextLengthW", h)
	if n > 8192 {
		return ""
	}
	b := make([]uint16, n+1)
	call(u, "GetWindowTextW", h, uintptr(unsafe.Pointer(&b[0])), n+1)
	return windows.UTF16ToString(b)
}
func rgb(r, g, b uint8) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }
func font(size, weight int) uintptr {
	return call(g, "CreateFontW", uintptr(int64(-size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, ptr(w("Segoe UI")))
}

type rect struct{ left, top, right, bottom int32 }
type drawItem struct {
	ctrlType, ctrlID, itemID, action, state uint32
	hwnd, hdc                               uintptr
	bounds                                  rect
	itemData                                uintptr
}

func paintButton(lp uintptr) uintptr {
	d := (*drawItem)(unsafe.Pointer(lp))
	brush := accentBrush
	color := rgb(12, 23, 40)
	if d.state&4 != 0 {
		brush = bgBrush
		color = rgb(100, 116, 139)
	}
	call(u, "FillRect", d.hdc, uintptr(unsafe.Pointer(&d.bounds)), brush)
	call(g, "SetBkMode", d.hdc, 1)
	call(g, "SetTextColor", d.hdc, color)
	call(g, "SelectObject", d.hdc, bodyFont)
	text := get(d.hwnd)
	call(u, "DrawTextW", d.hdc, ptr(w(text)), uintptr(len([]rune(text))), uintptr(unsafe.Pointer(&d.bounds)), 0x25)
	if d.state&0x10 != 0 {
		call(u, "DrawFocusRect", d.hdc, uintptr(unsafe.Pointer(&d.bounds)))
	}
	return 1
}
func ctl(kind, text string, style uint32, x, y, width, height, id int) uintptr {
	h := call(u, "CreateWindowExW", 0, ptr(w(kind)), ptr(w(text)), uintptr(style|wsChild|wsVisible), uintptr(x), uintptr(y), uintptr(width), uintptr(height), primary, uintptr(id), 0, 0)
	call(u, "SendMessageW", h, 0x30, bodyFont, 1)
	return h
}
func label(text string, x, y, width, height int) { ctl("STATIC", text, 0, x, y, width, height, 0) }
func chooseCA() {
	b := make([]uint16, 32768)
	filter := []uint16{'C', 'A', ' ', 'c', 'e', 'r', 't', 'i', 'f', 'i', 'c', 'a', 't', 'e', 's', 0, '*', '.', 'c', 'r', 't', ';', '*', '.', 'c', 'e', 'r', ';', '*', '.', 'p', 'e', 'm', 0, 0}
	ofn := openFileName{owner: primary, filter: &filter[0], file: &b[0], maxFile: uint32(len(b)), title: w("Choose trusted USB Control CA certificate"), flags: 0x80000 | 0x1000 | 0x800 | 0x8}
	ofn.size = uint32(unsafe.Sizeof(ofn))
	if call(comdlg, "GetOpenFileNameW", uintptr(unsafe.Pointer(&ofn))) != 0 {
		set(ca, windows.UTF16ToString(b))
	}
}
func modal(text string) {
	call(u, "MessageBoxW", primary, ptr(w(text)), ptr(w("PortCrest Setup")), 0x40)
}
func wndproc(hwnd uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case 0x138, 0x133: // static and edit coloring
		color := rgb(15, 23, 42)
		brush := whiteBrush
		if lp == subLabel {
			color = rgb(71, 85, 105)
		}
		if lp == safetyLabel {
			color = rgb(21, 96, 79)
			brush = bgBrush
		}
		if lp == result {
			color = rgb(12, 23, 40)
			brush = bgBrush
		}
		call(g, "SetTextColor", wp, color)
		call(g, "SetBkMode", wp, 1)
		return brush
	case 0x2b:
		return paintButton(lp)
	case wmCommand:
		switch wp & 0xffff {
		case 101:
			if !busy {
				chooseCA()
			}
		case 102:
			if busy {
				return 0
			}
			if call(shell, "IsUserAnAdmin") == 0 {
				modal("Windows needs administrator rights to install PortCrest. Close this window and open PortCrest Setup again so Windows can prompt for elevation.")
				return 0
			}
			cfg := loaded
			cfg.Server, cfg.Token, cfg.CAFile = strings.TrimSpace(get(server)), strings.TrimSpace(get(token)), strings.TrimSpace(get(ca))
			if cfg.Server == "" || (cfg.CAFile == "" && defaultCA == "") || cfg.Token == "" {
				modal("Enter the HTTPS enrollment URL, a fresh token, and a trusted CA if this package does not include one.")
				return 0
			}
			if cfg.Expired && strings.TrimSpace(get(token)) == loaded.Token {
				modal("This download's enrollment token has expired. Download PortCrest Setup again from the console.")
				return 0
			}
			busy = true
			set(token, "")
			call(u, "EnableWindow", start, 0)
			call(u, "EnableWindow", browse, 0)
			set(result, "Installing the agent service and tray companion. USB enforcement stays in dry-run.")
			go func() {
				txt := installAndEnroll(cfg)
				finished <- strings.ReplaceAll(txt, cfg.Token, "[redacted]")
				call(u, "PostMessageW", hwnd, wmDone, 0, 0)
			}()
			return 0
		}
	case wmDone:
		busy = false
		set(result, <-finished)
		call(u, "EnableWindow", start, 1)
		call(u, "EnableWindow", browse, 1)
		return 0
	case wmClose:
		if busy {
			modal("The enrollment check is still running. Wait for the result before closing.")
			return 0
		}
		call(u, "DestroyWindow", hwnd)
		return 0
	case wmDestroy:
		call(u, "PostQuitMessage", 0)
		return 0
	}
	return call(u, "DefWindowProcW", hwnd, uintptr(msg), wp, lp)
}

var loaded setupConfig

func main() {
	loaded = loadSetupConfig(os.Args[1:])
	if loaded.Silent && loaded.ready() {
		fmt.Fprintln(os.Stderr, installAndEnroll(loaded))
		return
	}
	runtime.LockOSThread()
	instance := call(k, "GetModuleHandleW", 0)
	bodyFont = font(16, 400)
	titleFont = font(31, 650)
	smallFont = font(14, 400)
	whiteBrush = call(g, "CreateSolidBrush", rgb(255, 255, 255))
	bgBrush = call(g, "CreateSolidBrush", rgb(239, 246, 247))
	accentBrush = call(g, "CreateSolidBrush", rgb(228, 190, 104))
	icon := call(u, "LoadImageW", instance, 2, 1, 48, 48, 0)
	className := w("PortCrestPilotWizard")
	wc := wndClass{instance: instance, wndProc: syscall.NewCallback(wndproc), cursor: call(u, "LoadCursorW", 0, 32512), background: whiteBrush, icon: icon, smallIcon: icon, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(u, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		return
	}
	primary = call(u, "CreateWindowExW", 0, ptr(className), ptr(w("PortCrest | USB Control setup")), 0x00CA0000, 0x80000000, 0x80000000, 746, 590, 0, 0, instance, 0)
	if primary == 0 {
		return
	}
	if icon != 0 {
		mark := ctl("STATIC", "", 3, 28, 24, 50, 50, 0)
		call(u, "SendMessageW", mark, 0x170, icon, 0)
	}
	titleLabel = ctl("STATIC", "PortCrest", 0, 91, 20, 500, 40, 0)
	call(u, "SendMessageW", titleLabel, 0x30, titleFont, 1)
	subLabel = ctl("STATIC", "USB Control   |   Endpoint setup   |   "+brand.Load().Version, 0, 92, 62, 590, 24, 0)
	call(u, "SendMessageW", subLabel, 0x30, smallFont, 1)
	safetyLabel = ctl("STATIC", "PILOT MODE  •  Installs the agent service and tray icon. USB enforcement stays in dry-run.", 0, 28, 100, 680, 30, 0)
	label("01   Enrollment gateway", 28, 146, 680, 24)
	server = ctl("EDIT", loaded.Server, 0x00800000|wsTabstop|0x80, 28, 176, 680, 34, 201)
	label("02   One-time enrollment token", 28, 226, 680, 24)
	token = ctl("EDIT", loaded.Token, 0x00800000|wsTabstop|0x20|0x80, 28, 256, 680, 34, 202)
	label("03   Trusted gateway CA certificate", 28, 306, 680, 24)
	ca = ctl("EDIT", "", 0x00800000|wsTabstop|0x80, 28, 336, 548, 34, 203)
	if defaultCA != "" {
		call(u, "SendMessageW", ca, 0x1501, 0, ptr(w("Included with this download — choose only to override")))
	}
	browse = ctl("BUTTON", "Browse…", wsTabstop, 586, 336, 122, 34, 101)
	start = ctl("BUTTON", "Install and enroll", wsTabstop|0xB, 28, 392, 280, 42, 102)
	label("Installs the service and tray companion.", 330, 402, 375, 24)
	readyText := "Ready. Windows will ask for administrator rights. USB enforcement stays in dry-run."
	if loaded.FromFile && loaded.Token != "" && !loaded.Expired {
		readyText = "This download includes a short-lived enrollment token. Install will enroll this computer automatically."
	}
	if loaded.Expired {
		readyText = "The enrollment token in this download has expired. Download PortCrest Setup again."
	}
	result = ctl("EDIT", readyText, 0x00800000|0x4|0x800|0x40, 28, 452, 680, 76, 204)

	call(u, "ShowWindow", primary, 5)
	call(u, "UpdateWindow", primary)
	if loaded.ready() {
		call(u, "PostMessageW", primary, wmCommand, 102, 0)
	}
	var m message
	for int32(call(u, "GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0)) > 0 {
		if call(u, "IsDialogMessageW", primary, uintptr(unsafe.Pointer(&m))) == 0 {
			call(u, "TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call(u, "DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
}
