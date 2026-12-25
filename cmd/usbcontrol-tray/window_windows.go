//go:build windows

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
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
	esAutoHScroll      = 0x0080
	esPassword         = 0x0020
	lbsNotify          = 0x0001
	cbsDropdownList    = 0x0003
	swHide             = 0
	swShow             = 5
	swRestore          = 9
	wmPaint            = 0x000F
	wmSize             = 0x0005
	wmEraseBkgnd       = 0x0014
	wmCtlColorStatic   = 0x0138
	wmCtlColorEdit     = 0x0133
	wmCtlColorListbox  = 0x0134
	wmCtlColorBtn      = 0x0135
	wmSetFont          = 0x0030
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
	idUnlockCode       = 2040
	idApplyUnlock      = 2041
)

var (
	mainHwnd                                           uintptr
	mainProcRef                                        = syscall.NewCallback(mainWndProc)
	titleFont, bodyFont, smallFont                     uintptr
	bgBrush, cardBrush, editBrush                      uintptr
	bannerLabel, modeLabel, hostLabel, endpointLabel   uintptr
	enrollLabel, policyLabel, postureLabel, syncLabel  uintptr
	rulesLabel, grantsLabel, requestsLabel, scanLabel  uintptr
	updateLabel                                        uintptr
	activityList, reasonEdit, minutesBox, vendorEdit   uintptr
	productEdit, serialEdit, classEdit, nameEdit       uintptr
	unlockEdit                                         uintptr
	filter                                             = "all"
	visibleEvents                                      []ipc.TrayEvent
	uiReady                                            bool
)

type rect struct{ left, top, right, bottom int32 }

func rgb(r, g, b uint8) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }

func font(size, weight int) uintptr {
	return call(gdi32, "CreateFontW", uintptr(int64(-size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, ptr(w("Segoe UI")))
}

func createMainWindow(instance uintptr) {
	titleFont = font(26, 650)
	bodyFont = font(16, 400)
	smallFont = font(13, 400)
	bgBrush = call(gdi32, "CreateSolidBrush", rgb(9, 19, 33))
	cardBrush = call(gdi32, "CreateSolidBrush", rgb(18, 31, 50))
	editBrush = call(gdi32, "CreateSolidBrush", rgb(13, 25, 43))
	className := w("PortCrestMainWindow")
	wc := wndClass{instance: instance, wndProc: mainProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), background: bgBrush, icon: icon, smallIcon: iconSmall, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		return
	}
	mainHwnd = call(user32, "CreateWindowExW", 0, ptr(className), ptr(w("PortCrest")), wsOverlappedWindow, 0x80000000, 0x80000000, 980, 760, 0, 0, instance, 0)
	if mainHwnd == 0 {
		return
	}
	if icon != 0 {
		mark := ctl(mainHwnd, "STATIC", "", 3, 24, 18, 40, 40, 0)
		call(user32, "SendMessageW", mark, stmSetIcon, icon, 0)
	}
	title := ctl(mainHwnd, "STATIC", "PortCrest", 0, 76, 16, 280, 32, 0)
	call(user32, "SendMessageW", title, wmSetFont, titleFont, 1)
	sub := ctl(mainHwnd, "STATIC", "USB Control  ·  Endpoint", 0, 78, 48, 280, 20, 0)
	call(user32, "SendMessageW", sub, wmSetFont, smallFont, 1)
	modeLabel = ctl(mainHwnd, "STATIC", "Connecting...", 0, 700, 22, 140, 24, 0)
	button(mainHwnd, "Sync policy now", 560, 18, 140, 32, idSyncNow)
	button(mainHwnd, "Open console", 710, 18, 120, 32, idOpenConsole)
	button(mainHwnd, "Hide to tray", 840, 18, 110, 32, idHideWindow)

	hostLabel = labeled(mainHwnd, "Hostname", 24, 92)
	endpointLabel = labeled(mainHwnd, "Endpoint", 250, 92)
	enrollLabel = labeled(mainHwnd, "Enrollment", 560, 92)
	policyLabel = labeled(mainHwnd, "Active policy", 24, 148)
	postureLabel = labeled(mainHwnd, "Default USB posture", 250, 148)
	syncLabel = labeled(mainHwnd, "Last sync", 560, 148)
	rulesLabel = ctl(mainHwnd, "STATIC", "Rules: waiting for the agent service", 0, 24, 204, 920, 22, 0)
	scanLabel = ctl(mainHwnd, "STATIC", "", 0, 24, 226, 920, 20, 0)
	updateLabel = ctl(mainHwnd, "STATIC", "Client: waiting for the agent service", 0, 24, 246, 920, 20, 0)
	grantsLabel = ctl(mainHwnd, "STATIC", "Temporary access: none", 0, 24, 268, 920, 36, 0)
	requestsLabel = ctl(mainHwnd, "STATIC", "Access requests: none", 0, 24, 304, 920, 36, 0)

	section(mainHwnd, "Recent USB activity and block log", 24, 328)
	button(mainHwnd, "All", 620, 324, 70, 26, idFilterAll)
	button(mainHwnd, "Blocked", 696, 324, 80, 26, idFilterBlocked)
	button(mainHwnd, "Allowed", 782, 324, 80, 26, idFilterAllowed)
	button(mainHwnd, "Request access", 868, 324, 82, 26, idRequestSelected)
	activityList = ctl(mainHwnd, "LISTBOX", "", wsBorder|wsVScroll|lbsNotify|wsTabstop, 24, 356, 926, 132, idActivity)

	section(mainHwnd, "Request USB access", 24, 500)
	labelAt(mainHwnd, "Device", 24, 528)
	nameEdit = edit(mainHwnd, "USB storage", 90, 524, 180, 26, idDeviceName)
	labelAt(mainHwnd, "VID", 280, 528)
	vendorEdit = edit(mainHwnd, "", 310, 524, 70, 26, idVendor)
	labelAt(mainHwnd, "PID", 390, 528)
	productEdit = edit(mainHwnd, "", 420, 524, 70, 26, idProduct)
	labelAt(mainHwnd, "Serial", 500, 528)
	serialEdit = edit(mainHwnd, "", 548, 524, 140, 26, idSerial)
	labelAt(mainHwnd, "Class", 698, 528)
	classEdit = edit(mainHwnd, "storage", 740, 524, 90, 26, idClass)
	labelAt(mainHwnd, "Reason", 24, 562)
	reasonEdit = edit(mainHwnd, "", 90, 558, 500, 26, idReason)
	labelAt(mainHwnd, "Minutes", 604, 562)
	minutesBox = ctl(mainHwnd, "COMBOBOX", "", cbsDropdownList|wsTabstop|wsVScroll, 664, 558, 90, 120, idMinutes)
	for _, item := range []string{"15", "30", "60", "120", "240"} {
		call(user32, "SendMessageW", minutesBox, cbAddString, 0, ptr(w(item)))
	}
	call(user32, "SendMessageW", minutesBox, cbSetCurSel, 2, 0)
	button(mainHwnd, "Submit request", 768, 556, 182, 30, idSubmitRequest)

	section(mainHwnd, "Offline unlock code", 24, 600)
	unlockEdit = ctl(mainHwnd, "EDIT", "", wsBorder|wsTabstop|esAutoHScroll|esPassword, 24, 628, 620, 28, idUnlockCode)
	call(user32, "SendMessageW", unlockEdit, wmSetFont, bodyFont, 1)
	button(mainHwnd, "Apply unlock code", 656, 626, 180, 30, idApplyUnlock)
	bannerLabel = ctl(mainHwnd, "STATIC", "Left-click the tray icon to reopen this window. Closing hides PortCrest to the tray.", 0, 24, 666, 926, 22, 0)
	uiReady = true
	refreshMain()
}

func labeled(parent uintptr, caption string, x, y int) uintptr {
	label := ctl(parent, "STATIC", caption, 0, x, y, 220, 18, 0)
	call(user32, "SendMessageW", label, wmSetFont, smallFont, 1)
	value := ctl(parent, "STATIC", "—", 0, x, y+18, 280, 22, 0)
	call(user32, "SendMessageW", value, wmSetFont, bodyFont, 1)
	return value
}

func section(parent uintptr, text string, x, y int) {
	h := ctl(parent, "STATIC", text, 0, x, y, 420, 22, 0)
	call(user32, "SendMessageW", h, wmSetFont, bodyFont, 1)
}

func labelAt(parent uintptr, text string, x, y int) {
	h := ctl(parent, "STATIC", text, 0, x, y, 60, 20, 0)
	call(user32, "SendMessageW", h, wmSetFont, smallFont, 1)
}

func ctl(parent uintptr, kind, text string, style uint32, x, y, width, height, id int) uintptr {
	h := call(user32, "CreateWindowExW", 0, ptr(w(kind)), ptr(w(text)), uintptr(style|wsChild|wsVisible), uintptr(x), uintptr(y), uintptr(width), uintptr(height), parent, uintptr(id), 0, 0)
	call(user32, "SendMessageW", h, wmSetFont, bodyFont, 1)
	return h
}

func button(parent uintptr, text string, x, y, width, height, id int) uintptr {
	return ctl(parent, "BUTTON", text, wsTabstop, x, y, width, height, id)
}

func edit(parent uintptr, text string, x, y, width, height, id int) uintptr {
	return ctl(parent, "EDIT", text, wsBorder|wsTabstop|esAutoHScroll, x, y, width, height, id)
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
	if reasonEdit != 0 {
		call(user32, "SetFocus", reasonEdit)
	}
}

func focusUnlock() {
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
	fillActivity(view)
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
		if i >= 3 {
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
		setBanner("Could not submit the access request: " + err.Error())
		return
	}
	setBanner("Access request submitted. An administrator can approve it in the console.")
	refreshMain()
}

func applyUnlock() {
	code := strings.TrimSpace(getText(unlockEdit))
	if code == "" {
		setBanner("Enter the one-time offline unlock code.")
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
		setBanner("Unlock code was not accepted: " + err.Error())
		return
	}
	until := resp.ExpiresAt
	if until == "" {
		until = resp.Detail
	}
	setBanner("Device unlocked until " + until)
	refreshMain()
}

func mainWndProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmRefresh:
		refreshMain()
		return 0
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
		if lp == bannerLabel {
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
