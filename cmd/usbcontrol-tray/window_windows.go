//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/tray"
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsTabstop          = 0x00010000
	wsVScroll          = 0x00200000
	wsBorder           = 0x00800000
	wsClipChildren     = 0x02000000
	esAutoHScroll      = 0x0080
	esPassword         = 0x0020
	lbsNotify          = 0x0001
	cbsDropdownList    = 0x0003
	bsOwnerDraw        = 0x0000000B
	swHide             = 0
	swShow             = 5
	swRestore          = 9
	wmPaint            = 0x000F
	wmSize             = 0x0005
	wmDrawItem         = 0x002B
	wmEraseBkgnd       = 0x0014
	wmCtlColorStatic   = 0x0138
	wmCtlColorEdit     = 0x0133
	wmCtlColorListbox  = 0x0134
	wmCtlColorBtn      = 0x0135
	wmSetFont          = 0x0030
	wmDpiChanged       = 0x02E0
	stmSetIcon         = 0x0170
	lbAddString        = 0x0180
	lbResetContent     = 0x0184
	lbGetCurSel        = 0x0188
	lbSetCurSel        = 0x0186
	cbAddString        = 0x0143
	cbGetCurSel        = 0x0147
	cbSetCurSel        = 0x014E
	cbResetContent     = 0x014B
	lbnSelChange       = 1
	scClose            = 0xF060
	scMinimize         = 0xF020
	wmSysCommand       = 0x0112
	odsSelected        = 0x0001
	idSyncNow          = 2001
	idOpenConsole      = 2002
	idHideWindow       = 2003
	idFilterAll        = 2010
	idFilterBlocked    = 2011
	idFilterAllowed    = 2012
	idActivity         = 2020
	idRequestSelected  = 2021
	idReason           = 2030
	idMinutes          = 2031
	idVendor           = 2032
	idProduct          = 2033
	idSerial           = 2034
	idClass            = 2035
	idDeviceName       = 2036
	idSubmitRequest    = 2037
	idDevicePicker     = 2038
	idUnlockCode       = 2040
	idApplyUnlock      = 2041
	idTabOverview      = 2050
	idTabActivity      = 2051
	idTabRequest       = 2052
	idTabUnlock        = 2053
	tabOverview        = 0
	tabActivity        = 1
	tabRequest         = 2
	tabUnlock          = 3
)

var (
	mainHwnd                                                    uintptr
	mainProcRef                                                 = syscall.NewCallback(mainWndProc)
	titleFont, bodyFont, smallFont, tabFont, logFont            uintptr
	bgBrush, cardBrush, editBrush, goldBrush, tabBrush          uintptr
	bannerLabel, modeLabel, hostLabel, endpointLabel            uintptr
	enrollLabel, policyLabel, postureLabel, syncLabel           uintptr
	rulesLabel, grantsLabel, requestsLabel, scanLabel           uintptr
	updateLabel                                                 uintptr
	activityList, reasonEdit, minutesBox, vendorEdit            uintptr
	productEdit, serialEdit, classEdit, nameEdit                uintptr
	unlockEdit, devicePicker, requestStatus, unlockStatus       uintptr
	overviewHeader, activityHeader, requestHeader, unlockHeader uintptr
	captionFor                                                  map[uintptr]uintptr
	requestCaptions                                             map[string]uintptr
	tabButtons                                                  [4]uintptr
	overviewCtrls, activityCtrls, requestCtrls, unlockCtrls     []uintptr
	filter                                                      = "all"
	visibleEvents                                               []ipc.TrayEvent
	uiReady                                                     bool
	currentTab                                                  = tabOverview
	currentDPI                                                  = 96
	layout                                                      tray.Layout
)

type rect struct{ left, top, right, bottom int32 }

type drawItem struct {
	ctlType, ctlID, itemID, itemAction, itemState uint32
	hwndItem, hdc                                 uintptr
	rcItem                                        rect
	itemData                                      uintptr
}

func rgb(r, g, b uint8) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }

func font(size, weight int) uintptr {
	scaled := tray.Scale(size, currentDPI)
	return call(gdi32, "CreateFontW", uintptr(int64(-scaled)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, ptr(w("Segoe UI")))
}

func logFace() uintptr {
	scaled := tray.Scale(14, currentDPI)
	return call(gdi32, "CreateFontW", uintptr(int64(-scaled)), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, ptr(w("Consolas")))
}

func systemDPI() int {
	if dpi := int(call(user32, "GetDpiForSystem")); dpi >= 96 {
		return dpi
	}
	return 96
}

func windowDPI(hwnd uintptr) int {
	if hwnd != 0 {
		if dpi := int(call(user32, "GetDpiForWindow", hwnd)); dpi >= 96 {
			return dpi
		}
	}
	return systemDPI()
}

func createMainWindow(instance uintptr) {
	currentDPI = systemDPI()
	titleFont = font(26, 650)
	bodyFont = font(16, 400)
	smallFont = font(13, 400)
	tabFont = font(15, 600)
	logFont = logFace()
	bgBrush = call(gdi32, "CreateSolidBrush", rgb(9, 19, 33))
	cardBrush = call(gdi32, "CreateSolidBrush", rgb(18, 31, 50))
	editBrush = call(gdi32, "CreateSolidBrush", rgb(13, 25, 43))
	goldBrush = call(gdi32, "CreateSolidBrush", rgb(196, 154, 74))
	tabBrush = call(gdi32, "CreateSolidBrush", rgb(24, 42, 68))
	captionFor = map[uintptr]uintptr{}
	requestCaptions = map[string]uintptr{}
	className := w("PortCrestMainWindow")
	wc := wndClass{instance: instance, wndProc: mainProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), background: bgBrush, icon: icon, smallIcon: iconSmall, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		return
	}
	width, height := tray.Scale(1040, currentDPI), tray.Scale(760, currentDPI)
	mainHwnd = call(user32, "CreateWindowExW", 0, ptr(className), ptr(w("PortCrest")), wsOverlappedWindow|wsClipChildren, 0x80000000, 0x80000000, uintptr(width), uintptr(height), 0, 0, instance, 0)
	if mainHwnd == 0 {
		return
	}
	currentDPI = windowDPI(mainHwnd)
	if icon != 0 {
		mark := ctl(mainHwnd, "STATIC", "", 3, tray.Scale(24, currentDPI), tray.Scale(18, currentDPI), tray.Scale(40, currentDPI), tray.Scale(40, currentDPI), 0)
		call(user32, "SendMessageW", mark, stmSetIcon, icon, 0)
	}
	title := ctl(mainHwnd, "STATIC", "PortCrest", 0, tray.Scale(76, currentDPI), tray.Scale(16, currentDPI), tray.Scale(280, currentDPI), tray.Scale(32, currentDPI), 0)
	call(user32, "SendMessageW", title, wmSetFont, titleFont, 1)
	sub := ctl(mainHwnd, "STATIC", "USB Control  ·  Endpoint  ·  "+brand.Load().Version, 0, tray.Scale(78, currentDPI), tray.Scale(48, currentDPI), tray.Scale(360, currentDPI), tray.Scale(20, currentDPI), 0)
	call(user32, "SendMessageW", sub, wmSetFont, smallFont, 1)
	modeLabel = ctl(mainHwnd, "STATIC", "Connecting...", 0, 0, 0, 10, 10, 0)
	button(mainHwnd, "Sync policy now", 0, 0, 10, 10, idSyncNow)
	button(mainHwnd, "Open console", 0, 0, 10, 10, idOpenConsole)
	button(mainHwnd, "Hide to tray", 0, 0, 10, 10, idHideWindow)

	tabButtons[0] = tabButton(mainHwnd, "Overview", idTabOverview)
	tabButtons[1] = tabButton(mainHwnd, "Activity Log", idTabActivity)
	tabButtons[2] = tabButton(mainHwnd, "Request Access", idTabRequest)
	tabButtons[3] = tabButton(mainHwnd, "Offline Unlock", idTabUnlock)

	hostLabel = labeled(mainHwnd, "Hostname", 0, 0, &overviewCtrls)
	endpointLabel = labeled(mainHwnd, "Endpoint ID", 0, 0, &overviewCtrls)
	enrollLabel = labeled(mainHwnd, "Enrollment", 0, 0, &overviewCtrls)
	policyLabel = labeled(mainHwnd, "Active policy", 0, 0, &overviewCtrls)
	postureLabel = labeled(mainHwnd, "Default USB posture", 0, 0, &overviewCtrls)
	syncLabel = labeled(mainHwnd, "Last sync", 0, 0, &overviewCtrls)
	rulesLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Which policy applies: waiting for the agent service", 0, 0, 0, 10, 10, 0))
	scanLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "", 0, 0, 0, 10, 10, 0))
	updateLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Client: waiting for the agent service", 0, 0, 0, 10, 10, 0))
	grantsLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Temporary access: none", 0, 0, 0, 10, 10, 0))
	requestsLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Access requests: none", 0, 0, 0, 10, 10, 0))

	activityHeader = track(&activityCtrls, section(mainHwnd, "Recent USB activity and block log"))
	track(&activityCtrls, button(mainHwnd, "All", 0, 0, 10, 10, idFilterAll))
	track(&activityCtrls, button(mainHwnd, "Blocked", 0, 0, 10, 10, idFilterBlocked))
	track(&activityCtrls, button(mainHwnd, "Allowed", 0, 0, 10, 10, idFilterAllowed))
	track(&activityCtrls, button(mainHwnd, "Request access for selected", 0, 0, 10, 10, idRequestSelected))
	activityList = track(&activityCtrls, ctl(mainHwnd, "LISTBOX", "", wsBorder|wsVScroll|lbsNotify|wsTabstop, 0, 0, 10, 10, idActivity))
	call(user32, "SendMessageW", activityList, wmSetFont, logFont, 1)

	requestHeader = track(&requestCtrls, section(mainHwnd, "Request USB access"))
	requestCaptions["Device"] = track(&requestCtrls, labelAt(mainHwnd, "Device", 0, 0))
	devicePicker = track(&requestCtrls, ctl(mainHwnd, "COMBOBOX", "", cbsDropdownList|wsTabstop|wsVScroll, 0, 0, 10, 10, idDevicePicker))
	nameEdit = track(&requestCtrls, edit(mainHwnd, "USB storage", 0, 0, 10, 10, idDeviceName))
	requestCaptions["VID"] = track(&requestCtrls, labelAt(mainHwnd, "VID", 0, 0))
	vendorEdit = track(&requestCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idVendor))
	requestCaptions["PID"] = track(&requestCtrls, labelAt(mainHwnd, "PID", 0, 0))
	productEdit = track(&requestCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idProduct))
	requestCaptions["Serial"] = track(&requestCtrls, labelAt(mainHwnd, "Serial", 0, 0))
	serialEdit = track(&requestCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idSerial))
	requestCaptions["Class"] = track(&requestCtrls, labelAt(mainHwnd, "Class", 0, 0))
	classEdit = track(&requestCtrls, edit(mainHwnd, "storage", 0, 0, 10, 10, idClass))
	requestCaptions["Reason"] = track(&requestCtrls, labelAt(mainHwnd, "Reason", 0, 0))
	reasonEdit = track(&requestCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idReason))
	requestCaptions["Minutes"] = track(&requestCtrls, labelAt(mainHwnd, "Minutes", 0, 0))
	minutesBox = track(&requestCtrls, ctl(mainHwnd, "COMBOBOX", "", cbsDropdownList|wsTabstop|wsVScroll, 0, 0, 10, 120, idMinutes))
	for _, item := range []string{"15", "30", "60", "120", "240"} {
		call(user32, "SendMessageW", minutesBox, cbAddString, 0, ptr(w(item)))
	}
	call(user32, "SendMessageW", minutesBox, cbSetCurSel, 2, 0)
	track(&requestCtrls, button(mainHwnd, "Submit request", 0, 0, 10, 10, idSubmitRequest))
	requestStatus = track(&requestCtrls, ctl(mainHwnd, "STATIC", "Submitted requests appear here after you send one.", 0, 0, 0, 10, 10, 0))

	unlockHeader = track(&unlockCtrls, section(mainHwnd, "Offline unlock code"))
	unlockEdit = track(&unlockCtrls, ctl(mainHwnd, "EDIT", "", wsBorder|wsTabstop|esAutoHScroll|esPassword, 0, 0, 10, 10, idUnlockCode))
	call(user32, "SendMessageW", unlockEdit, wmSetFont, bodyFont, 1)
	track(&unlockCtrls, button(mainHwnd, "Apply unlock code", 0, 0, 10, 10, idApplyUnlock))
	unlockStatus = track(&unlockCtrls, ctl(mainHwnd, "STATIC", "Paste the one-time code from an administrator. The device fields on Request Access are used when present.", 0, 0, 0, 10, 10, 0))

	bannerLabel = ctl(mainHwnd, "STATIC", "Left-click the tray icon to reopen this window. Closing hides PortCrest to the tray.", 0, 0, 0, 10, 10, 0)
	uiReady = true
	layoutMain()
	showTab(tabOverview)
	refreshMain()
}

func track(group *[]uintptr, hwnd uintptr) uintptr {
	*group = append(*group, hwnd)
	return hwnd
}

func labeled(parent uintptr, caption string, x, y int, group *[]uintptr) uintptr {
	label := track(group, ctl(parent, "STATIC", caption, 0, x, y, 220, 18, 0))
	call(user32, "SendMessageW", label, wmSetFont, smallFont, 1)
	value := track(group, ctl(parent, "STATIC", "—", 0, x, y+18, 280, 22, 0))
	call(user32, "SendMessageW", value, wmSetFont, bodyFont, 1)
	captionFor[value] = label
	return value
}

func section(parent uintptr, text string) uintptr {
	h := ctl(parent, "STATIC", text, 0, 0, 0, 420, 22, 0)
	call(user32, "SendMessageW", h, wmSetFont, bodyFont, 1)
	return h
}

func labelAt(parent uintptr, text string, x, y int) uintptr {
	h := ctl(parent, "STATIC", text, 0, x, y, 80, 20, 0)
	call(user32, "SendMessageW", h, wmSetFont, smallFont, 1)
	return h
}

func ctl(parent uintptr, kind, text string, style uint32, x, y, width, height, id int) uintptr {
	h := call(user32, "CreateWindowExW", 0, ptr(w(kind)), ptr(w(text)), uintptr(style|wsChild|wsVisible), uintptr(x), uintptr(y), uintptr(width), uintptr(height), parent, uintptr(id), 0, 0)
	call(user32, "SendMessageW", h, wmSetFont, bodyFont, 1)
	return h
}

func button(parent uintptr, text string, x, y, width, height, id int) uintptr {
	return ctl(parent, "BUTTON", text, wsTabstop, x, y, width, height, id)
}

func tabButton(parent uintptr, text string, id int) uintptr {
	h := ctl(parent, "BUTTON", text, wsTabstop|bsOwnerDraw, 0, 0, 10, 10, id)
	call(user32, "SendMessageW", h, wmSetFont, tabFont, 1)
	return h
}

func edit(parent uintptr, text string, x, y, width, height, id int) uintptr {
	return ctl(parent, "EDIT", text, wsBorder|wsTabstop|esAutoHScroll, x, y, width, height, id)
}

func move(h uintptr, b tray.Box) {
	if h != 0 {
		call(user32, "MoveWindow", h, uintptr(b.Left), uintptr(b.Top), uintptr(b.Width), uintptr(b.Height), 1)
	}
}

func layoutMain() {
	if mainHwnd == 0 {
		return
	}
	var rc rect
	call(user32, "GetClientRect", mainHwnd, uintptr(unsafe.Pointer(&rc)))
	width, height := int(rc.right-rc.left), int(rc.bottom-rc.top)
	if width <= 0 || height <= 0 {
		return
	}
	currentDPI = windowDPI(mainHwnd)
	layout = tray.ComputeLayout(width, height, currentDPI)
	move(modeLabel, layout.Mode)
	move(findButton(idSyncNow), layout.Sync)
	move(findButton(idOpenConsole), layout.Console)
	move(findButton(idHideWindow), layout.Hide)
	for i, tab := range layout.Tabs {
		move(tabButtons[i], tab)
	}
	placeOverview()
	placeActivity()
	placeRequest()
	placeUnlock()
	banner := tray.Box{Left: layout.Margin, Top: height - tray.Scale(36, currentDPI), Width: width - 2*layout.Margin, Height: tray.Scale(22, currentDPI)}
	banner.Right = banner.Left + banner.Width
	banner.Bottom = banner.Top + banner.Height
	move(bannerLabel, banner)
}

func findButton(id int) uintptr {
	return call(user32, "GetDlgItem", mainHwnd, uintptr(id))
}

func placeOverview() {
	top := layout.Tabs[0].Bottom + layout.Gap + tray.Scale(8, currentDPI)
	colW := (layout.Width - 2*layout.Margin - 2*layout.Gap) / 3
	placeLabeled(hostLabel, layout.Margin, top, colW)
	placeLabeled(endpointLabel, layout.Margin+colW+layout.Gap, top, colW)
	placeLabeled(enrollLabel, layout.Margin+2*(colW+layout.Gap), top, colW)
	row2 := top + tray.Scale(64, currentDPI)
	placeLabeled(policyLabel, layout.Margin, row2, colW)
	placeLabeled(postureLabel, layout.Margin+colW+layout.Gap, row2, colW)
	placeLabeled(syncLabel, layout.Margin+2*(colW+layout.Gap), row2, colW)
	y := row2 + tray.Scale(72, currentDPI)
	full := layout.Width - 2*layout.Margin
	move(rulesLabel, boxAt(layout.Margin, y, full, tray.Scale(40, currentDPI)))
	move(scanLabel, boxAt(layout.Margin, y+tray.Scale(44, currentDPI), full, tray.Scale(24, currentDPI)))
	move(updateLabel, boxAt(layout.Margin, y+tray.Scale(68, currentDPI), full, tray.Scale(24, currentDPI)))
	move(grantsLabel, boxAt(layout.Margin, y+tray.Scale(96, currentDPI), full, tray.Scale(56, currentDPI)))
	move(requestsLabel, boxAt(layout.Margin, y+tray.Scale(160, currentDPI), full, tray.Scale(72, currentDPI)))
}

func placeLabeled(value uintptr, x, y, width int) {
	if value == 0 {
		return
	}
	move(captionFor[value], boxAt(x, y, width, tray.Scale(18, currentDPI)))
	move(value, boxAt(x, y+tray.Scale(20, currentDPI), width, tray.Scale(24, currentDPI)))
}

func placeActivity() {
	move(activityHeader, boxAt(layout.Margin, layout.Tabs[0].Bottom+layout.Gap, tray.Scale(420, currentDPI), tray.Scale(24, currentDPI)))
	move(findButton(idFilterAll), layout.FilterAll)
	move(findButton(idFilterBlocked), layout.FilterBlocked)
	move(findButton(idFilterAllowed), layout.FilterAllowed)
	move(findButton(idRequestSelected), layout.RequestSelected)
	move(activityList, layout.Activity)
}

func placeRequest() {
	top := layout.Tabs[0].Bottom + layout.Gap + tray.Scale(8, currentDPI)
	full := layout.Width - 2*layout.Margin
	move(requestHeader, boxAt(layout.Margin, top, full, tray.Scale(24, currentDPI)))
	y := top + tray.Scale(40, currentDPI)
	placeField("Device", layout.Margin, y, tray.Scale(70, currentDPI), devicePicker, tray.Scale(280, currentDPI))
	placeField("", layout.Margin+tray.Scale(360, currentDPI), y, 0, nameEdit, tray.Scale(240, currentDPI))
	y += tray.Scale(44, currentDPI)
	placeField("VID", layout.Margin, y, tray.Scale(40, currentDPI), vendorEdit, tray.Scale(90, currentDPI))
	placeField("PID", layout.Margin+tray.Scale(150, currentDPI), y, tray.Scale(40, currentDPI), productEdit, tray.Scale(90, currentDPI))
	placeField("Serial", layout.Margin+tray.Scale(300, currentDPI), y, tray.Scale(56, currentDPI), serialEdit, tray.Scale(180, currentDPI))
	placeField("Class", layout.Margin+tray.Scale(560, currentDPI), y, tray.Scale(50, currentDPI), classEdit, tray.Scale(120, currentDPI))
	y += tray.Scale(44, currentDPI)
	placeField("Reason", layout.Margin, y, tray.Scale(70, currentDPI), reasonEdit, full-tray.Scale(280, currentDPI))
	placeField("Minutes", layout.Width-layout.Margin-tray.Scale(190, currentDPI), y, tray.Scale(70, currentDPI), minutesBox, tray.Scale(110, currentDPI))
	y += tray.Scale(52, currentDPI)
	move(findButton(idSubmitRequest), boxAt(layout.Margin, y, tray.Scale(180, currentDPI), tray.Scale(34, currentDPI)))
	move(requestStatus, boxAt(layout.Margin, y+tray.Scale(50, currentDPI), full, tray.Scale(120, currentDPI)))
}

func placeUnlock() {
	top := layout.Tabs[0].Bottom + layout.Gap + tray.Scale(8, currentDPI)
	full := layout.Width - 2*layout.Margin
	move(unlockHeader, boxAt(layout.Margin, top, full, tray.Scale(24, currentDPI)))
	y := top + tray.Scale(48, currentDPI)
	move(unlockEdit, boxAt(layout.Margin, y, full-tray.Scale(220, currentDPI), tray.Scale(32, currentDPI)))
	move(findButton(idApplyUnlock), boxAt(layout.Width-layout.Margin-tray.Scale(200, currentDPI), y, tray.Scale(200, currentDPI), tray.Scale(32, currentDPI)))
	move(unlockStatus, boxAt(layout.Margin, y+tray.Scale(52, currentDPI), full, tray.Scale(80, currentDPI)))
}

func placeField(caption string, x, y, capW int, field uintptr, fieldW int) {
	if caption != "" {
		if hwnd := requestCaptions[caption]; hwnd != 0 {
			move(hwnd, boxAt(x, y+tray.Scale(4, currentDPI), capW, tray.Scale(20, currentDPI)))
		}
		x += capW + tray.Scale(8, currentDPI)
	}
	move(field, boxAt(x, y, fieldW, tray.Scale(28, currentDPI)))
}

func boxAt(x, y, w, h int) tray.Box {
	return tray.Box{Left: x, Top: y, Right: x + w, Bottom: y + h, Width: w, Height: h}
}

func showTab(tab int) {
	currentTab = tab
	setGroupVisible(overviewCtrls, tab == tabOverview)
	setGroupVisible(activityCtrls, tab == tabActivity)
	setGroupVisible(requestCtrls, tab == tabRequest)
	setGroupVisible(unlockCtrls, tab == tabUnlock)
	for _, hwnd := range tabButtons {
		call(user32, "InvalidateRect", hwnd, 0, 1)
	}
}

func setGroupVisible(group []uintptr, visible bool) {
	cmd := uintptr(swHide)
	if visible {
		cmd = swShow
	}
	for _, hwnd := range group {
		if hwnd != 0 {
			call(user32, "ShowWindow", hwnd, cmd)
		}
	}
}

func setText(h uintptr, text string) {
	if h != 0 {
		call(user32, "SetWindowTextW", h, ptr(w(text)))
	}
}

func getText(h uintptr) string {
	n := call(user32, "GetWindowTextLengthW", h)
	if n == 0 || n > 4096 {
		return ""
	}
	b := make([]uint16, n+1)
	call(user32, "GetWindowTextW", h, uintptr(unsafe.Pointer(&b[0])), n+1)
	return windows.UTF16ToString(b)
}

func showMainWindow() {
	if mainHwnd == 0 {
		return
	}
	call(user32, "ShowWindow", mainHwnd, swRestore)
	call(user32, "ShowWindow", mainHwnd, swShow)
	call(user32, "SetForegroundWindow", mainHwnd)
	refreshMain()
}

func hideMainWindow() {
	if mainHwnd != 0 {
		call(user32, "ShowWindow", mainHwnd, swHide)
	}
}

func focusRequest() {
	showTab(tabRequest)
	if reasonEdit != 0 {
		call(user32, "SetFocus", reasonEdit)
	}
}

func focusUnlock() {
	showTab(tabUnlock)
	if unlockEdit != 0 {
		call(user32, "SetFocus", unlockEdit)
	}
}

func setBanner(text string) {
	setText(bannerLabel, text)
}

func refreshMain() {
	if !uiReady || mainHwnd == 0 {
		return
	}
	view := latest
	if view.Mode == "" {
		view = currentView()
		latest = view
	}
	mode := view.Mode
	if mode == "" {
		mode = "Connecting..."
	}
	setText(modeLabel, mode)
	setText(hostLabel, emptyDash(view.Hostname))
	setText(endpointLabel, emptyDash(view.Endpoint))
	setText(enrollLabel, emptyDash(view.Enrollment))
	policy := view.PolicyName
	if view.PolicyVersion > 0 {
		policy = fmt.Sprintf("%s  ·  v%d", emptyDash(view.PolicyName), view.PolicyVersion)
	}
	setText(policyLabel, emptyDash(policy))
	setText(postureLabel, emptyDash(view.DefaultPosture))
	syncText := view.LastSyncLabel
	if view.SyncStatus != "" {
		syncText = view.SyncStatus + "  ·  " + emptyDash(view.LastSyncLabel)
	}
	setText(syncLabel, emptyDash(syncText))
	if view.RuleSummary != "" {
		setText(rulesLabel, "Which policy applies: "+view.RuleSummary)
	} else if view.Connected {
		setText(rulesLabel, "Which policy applies: waiting for the first signed policy.")
	} else {
		setText(rulesLabel, view.Detail)
	}
	setText(scanLabel, view.Scan)
	if view.UpdateStatus != "" {
		setText(updateLabel, "Client: "+view.UpdateStatus)
	} else {
		setText(updateLabel, "Client: waiting for the agent service")
	}
	setText(grantsLabel, grantSummary(view))
	setText(requestsLabel, requestSummary(view))
	setText(requestStatus, requestSummary(view))
	fillActivity(view)
	fillDevicePicker(view)
}

func emptyDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}

func grantSummary(view tray.View) string {
	if len(view.Grants) == 0 {
		return "Temporary access: none active"
	}
	parts := make([]string, 0, len(view.Grants))
	for _, grant := range view.Grants {
		item := strings.TrimSpace(grant.VendorID + ":" + grant.ProductID)
		if grant.Serial != "" {
			item += " " + grant.Serial
		}
		if grant.ExpiresAt != "" {
			item += " until " + tray.FormatSyncTime(grant.ExpiresAt)
		}
		if grant.Source != "" {
			item += " (" + grant.Source + ")"
		}
		parts = append(parts, item)
	}
	return "Temporary access: " + strings.Join(parts, "  ·  ")
}

func requestSummary(view tray.View) string {
	if len(view.Requests) == 0 {
		return "Access requests: none submitted from this computer"
	}
	parts := make([]string, 0, len(view.Requests))
	for i, req := range view.Requests {
		if i >= 5 {
			break
		}
		name := req.Name
		if name == "" {
			name = "USB device"
		}
		parts = append(parts, fmt.Sprintf("%s (%s, %d min)", name, emptyDash(req.Status), req.Minutes))
	}
	return "Access requests: " + strings.Join(parts, "  ·  ")
}

func fillActivity(view tray.View) {
	visibleEvents = tray.FilterEvents(view.Events, filter)
	call(user32, "SendMessageW", activityList, lbResetContent, 0, 0)
	if len(visibleEvents) == 0 {
		call(user32, "SendMessageW", activityList, lbAddString, 0, ptr(w("No USB activity recorded yet on this computer.")))
		return
	}
	for _, event := range visibleEvents {
		call(user32, "SendMessageW", activityList, lbAddString, 0, ptr(w(tray.EventLine(event))))
	}
}

func fillDevicePicker(view tray.View) {
	if devicePicker == 0 {
		return
	}
	call(user32, "SendMessageW", devicePicker, cbResetContent, 0, 0)
	seen := map[string]bool{}
	for _, event := range view.Events {
		label := strings.TrimSpace(event.Name)
		if label == "" {
			label = "USB device"
		}
		key := label + "|" + event.VendorID + "|" + event.ProductID + "|" + event.Serial
		if seen[key] {
			continue
		}
		seen[key] = true
		call(user32, "SendMessageW", devicePicker, cbAddString, 0, ptr(w(label+"  "+event.VendorID+":"+event.ProductID)))
	}
}

func selectedEvent() (ipc.TrayEvent, bool) {
	index := int(int32(call(user32, "SendMessageW", activityList, lbGetCurSel, 0, 0)))
	if index < 0 || index >= len(visibleEvents) {
		return ipc.TrayEvent{}, false
	}
	return visibleEvents[index], true
}

func applySelectedDevice() {
	event, ok := selectedEvent()
	if !ok {
		setBanner("Select a USB activity row first.")
		showTab(tabActivity)
		return
	}
	setText(nameEdit, event.Name)
	setText(vendorEdit, event.VendorID)
	setText(productEdit, event.ProductID)
	setText(serialEdit, event.Serial)
	setText(classEdit, emptyDashClass(event.Class))
	setBanner("Device copied into the access request form.")
	focusRequest()
}

func applyPickedDevice() {
	index := int(int32(call(user32, "SendMessageW", devicePicker, cbGetCurSel, 0, 0)))
	if index < 0 || index >= len(latest.Events) {
		return
	}
	seen := map[string]int{}
	order := []ipc.TrayEvent{}
	for _, event := range latest.Events {
		label := strings.TrimSpace(event.Name)
		if label == "" {
			label = "USB device"
		}
		key := label + "|" + event.VendorID + "|" + event.ProductID + "|" + event.Serial
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = len(order)
		order = append(order, event)
	}
	if index >= len(order) {
		return
	}
	event := order[index]
	setText(nameEdit, event.Name)
	setText(vendorEdit, event.VendorID)
	setText(productEdit, event.ProductID)
	setText(serialEdit, event.Serial)
	setText(classEdit, emptyDashClass(event.Class))
}

func emptyDashClass(value string) string {
	if strings.TrimSpace(value) == "" {
		return "storage"
	}
	return value
}

func submitRequest() {
	reason := strings.TrimSpace(getText(reasonEdit))
	if reason == "" {
		setBanner("Add a short reason so an administrator knows why this USB device is needed.")
		setText(requestStatus, "Add a short reason so an administrator knows why this USB device is needed.")
		focusRequest()
		return
	}
	minutes := 60
	if index := int(int32(call(user32, "SendMessageW", minutesBox, cbGetCurSel, 0, 0))); index >= 0 {
		switch index {
		case 0:
			minutes = 15
		case 1:
			minutes = 30
		case 2:
			minutes = 60
		case 3:
			minutes = 120
		case 4:
			minutes = 240
		}
	}
	_, err := ipc.Call("", ipc.Request{
		Op: "request", Reason: reason, Minutes: minutes,
		VendorID: strings.TrimSpace(getText(vendorEdit)), ProductID: strings.TrimSpace(getText(productEdit)),
		Serial: strings.TrimSpace(getText(serialEdit)), ClassName: emptyDashClass(getText(classEdit)),
		Name: strings.TrimSpace(getText(nameEdit)),
	})
	if err != nil {
		msg := "Could not submit the access request: " + err.Error()
		setBanner(msg)
		setText(requestStatus, msg)
		return
	}
	msg := "Access request submitted. An administrator can approve it in the console."
	setBanner(msg)
	setText(requestStatus, msg)
	refreshMain()
}

func applyUnlock() {
	code := strings.TrimSpace(getText(unlockEdit))
	if code == "" {
		setBanner("Enter the one-time offline unlock code.")
		setText(unlockStatus, "Enter the one-time offline unlock code.")
		focusUnlock()
		return
	}
	resp, err := ipc.Call("", ipc.Request{
		Op: "unlock", Code: code,
		VendorID: strings.TrimSpace(getText(vendorEdit)), ProductID: strings.TrimSpace(getText(productEdit)),
		Serial: strings.TrimSpace(getText(serialEdit)), ClassName: emptyDashClass(getText(classEdit)),
		Name: strings.TrimSpace(getText(nameEdit)),
	})
	setText(unlockEdit, "")
	if err != nil {
		msg := "Unlock code was not accepted: " + err.Error()
		setBanner(msg)
		setText(unlockStatus, msg)
		return
	}
	until := resp.ExpiresAt
	if until == "" {
		until = resp.Detail
	}
	msg := "Device unlocked until " + until
	setBanner(msg)
	setText(unlockStatus, msg)
	refreshMain()
}

func drawTab(item *drawItem) {
	if item == nil {
		return
	}
	active := false
	for i, hwnd := range tabButtons {
		if hwnd == item.hwndItem && currentTab == i {
			active = true
			break
		}
	}
	brush := tabBrush
	text := rgb(237, 243, 252)
	if active {
		brush = goldBrush
		text = rgb(9, 19, 33)
	}
	call(user32, "FillRect", item.hdc, uintptr(unsafe.Pointer(&item.rcItem)), brush)
	call(gdi32, "SetBkMode", item.hdc, 1)
	call(gdi32, "SetTextColor", item.hdc, text)
	call(gdi32, "SelectObject", item.hdc, tabFont)
	label := windows.StringToUTF16(getText(item.hwndItem))
	if len(label) > 0 {
		call(user32, "DrawTextW", item.hdc, uintptr(unsafe.Pointer(&label[0])), uintptr(len(label)-1), uintptr(unsafe.Pointer(&item.rcItem)), 0x25) // DT_CENTER|DT_VCENTER|DT_SINGLELINE
	}
}

func mainWndProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmRefresh:
		refreshMain()
		return 0
	case wmSize:
		layoutMain()
		return 0
	case wmDpiChanged:
		currentDPI = int(wp & 0xffff)
		if lp != 0 {
			suggested := (*rect)(unsafe.Pointer(lp))
			call(user32, "SetWindowPos", h, 0, uintptr(suggested.left), uintptr(suggested.top), uintptr(suggested.right-suggested.left), uintptr(suggested.bottom-suggested.top), 0x0014)
		}
		layoutMain()
		return 0
	case wmDrawItem:
		drawTab((*drawItem)(unsafe.Pointer(lp)))
		return 1
	case wmEraseBkgnd:
		var rc rect
		call(user32, "GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
		call(user32, "FillRect", wp, uintptr(unsafe.Pointer(&rc)), bgBrush)
		return 1
	case wmCtlColorStatic, wmCtlColorBtn:
		call(gdi32, "SetTextColor", wp, rgb(237, 243, 252))
		call(gdi32, "SetBkMode", wp, 1)
		if lp == modeLabel {
			if latest.DryRun || !latest.Connected {
				call(gdi32, "SetTextColor", wp, rgb(228, 190, 104))
			} else {
				call(gdi32, "SetTextColor", wp, rgb(94, 196, 176))
			}
		}
		if lp == bannerLabel || lp == requestStatus || lp == unlockStatus {
			call(gdi32, "SetTextColor", wp, rgb(184, 199, 218))
		}
		return cardBrush
	case wmCtlColorEdit, wmCtlColorListbox:
		call(gdi32, "SetTextColor", wp, rgb(237, 243, 252))
		call(gdi32, "SetBkColor", wp, rgb(13, 25, 43))
		return editBrush
	case wmCommand:
		id := wp & 0xffff
		notify := (wp >> 16) & 0xffff
		switch id {
		case idSyncNow:
			syncPolicy()
		case idOpenConsole:
			openConsole()
		case idHideWindow:
			hideMainWindow()
		case idTabOverview:
			showTab(tabOverview)
		case idTabActivity:
			showTab(tabActivity)
		case idTabRequest:
			showTab(tabRequest)
		case idTabUnlock:
			showTab(tabUnlock)
		case idFilterAll:
			filter = "all"
			fillActivity(latest)
		case idFilterBlocked:
			filter = "blocked"
			fillActivity(latest)
		case idFilterAllowed:
			filter = "allowed"
			fillActivity(latest)
		case idRequestSelected:
			applySelectedDevice()
		case idSubmitRequest:
			submitRequest()
		case idApplyUnlock:
			applyUnlock()
		case idDevicePicker:
			if notify == 1 { // CBN_SELCHANGE
				applyPickedDevice()
			}
		case idActivity:
			if notify == lbnSelChange {
				if event, ok := selectedEvent(); ok {
					setBanner(tray.EventLine(event))
				}
			}
		}
		return 0
	case wmSysCommand:
		if wp == scClose || wp == scMinimize {
			hideMainWindow()
			return 0
		}
	case wmClose:
		hideMainWindow()
		return 0
	case wmDestroy:
		mainHwnd = 0
		return 0
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}
