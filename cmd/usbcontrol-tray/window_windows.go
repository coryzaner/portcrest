//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/tray"
)

const (
	wsOverlappedWindow      = 0x00CF0000
	wsVisible               = 0x10000000
	wsChild                 = 0x40000000
	wsTabstop               = 0x00010000
	wsVScroll               = 0x00200000
	wsBorder                = 0x00800000
	wsClipChildren          = 0x02000000
	esAutoHScroll           = 0x0080
	esPassword              = 0x0020
	bsOwnerDraw             = 0x0000000B
	swHide                  = 0
	swShow                  = 5
	swRestore               = 9
	wmPaint                 = 0x000F
	wmSize                  = 0x0005
	wmDrawItem              = 0x002B
	wmEraseBkgnd            = 0x0014
	wmCtlColorStatic        = 0x0138
	wmCtlColorEdit          = 0x0133
	wmCtlColorListbox       = 0x0134
	wmCtlColorBtn           = 0x0135
	wmNotify                = 0x004E
	wmSetFont               = 0x0030
	wmDpiChanged            = 0x02E0
	stmSetIcon              = 0x0170
	enChange                = 0x0300
	scClose                 = 0xF060
	scMinimize              = 0xF020
	wmSysCommand            = 0x0112
	lvsReport               = 0x0001
	lvsSingleSel            = 0x0004
	lvsShowSelAlways        = 0x0008
	lvmFirst                = 0x1000
	lvmDeleteAllItems       = lvmFirst + 9
	lvmGetNextItem          = lvmFirst + 12
	lvmSetBkColor           = lvmFirst + 1
	lvmSetTextColor         = lvmFirst + 36
	lvmSetTextBkColor       = lvmFirst + 38
	lvmInsertItem           = lvmFirst + 77
	lvmSetItemText          = lvmFirst + 116
	lvmInsertColumn         = lvmFirst + 97
	lvmSetExtStyle          = lvmFirst + 54
	lvmSetColumnWidth       = lvmFirst + 30
	lvsExFullRowSelect      = 0x00000020
	lvniSelected            = 0x0002
	lvifText                = 0x0001
	lvcfFmtWidthText        = 0x0007
	idSyncNow               = 2001
	idExport                = 2002
	idCopyID                = 2003
	idSearch                = 2004
	idFilterAll             = 2010
	idFilterBlocked         = 2011
	idFilterAllowed         = 2012
	idActivity              = 2020
	idReason                = 2030
	idUnlockCode            = 2040
	idApplyUnlock           = 2041
	idSubmitRequest         = 2037
	idOpenWizard            = 2039
	idTabOverview           = 2050
	idTabActivity           = 2051
	idTabRequest            = 2052
	idTabUnlock             = 2053
	idTabPolicy             = 2054
	idDur15                 = 2070
	idDur30                 = 2071
	idDur60                 = 2072
	idDur4h                 = 2073
	idActivitySearch        = 2080
	idActivityFilterAll     = 2081
	idActivityFilterBlocked = 2082
	idActivityFilterAllowed = 2083
	idActivityPage          = 2084
	idRequestList           = 2090
	idRequestOpen           = 2091
	idUnlockPage            = 2092
	idApplyUnlockPage       = 2093
	tabOverview             = 0
	tabActivity             = 1
	tabRequest              = 2
	tabUnlock               = 3
	tabPolicy               = 4
)

var (
	mainHwnd                                                         uintptr
	mainProcRef                                                      = syscall.NewCallback(mainWndProc)
	titleFont, bodyFont, smallFont, tabFont, logFont                 uintptr
	bgBrush, cardBrush, editBrush, goldBrush, sideBrush, borderBrush uintptr
	brandTitle, titleLabel, subtitleLabel, modeLabel, versionLabel   uintptr
	hostLabel, endpointLabel, enrollLabel, statusLabel               uintptr
	kpiTitle                                                         [3]uintptr
	kpiValue                                                         [3]uintptr
	kpiHint                                                          [3]uintptr
	searchEdit, activityList, unlockEdit                             uintptr
	deviceNameLabel, deviceMetaLabel, requestStatus, unlockStatus    uintptr
	policyDetail                                                     uintptr
	activitySearch, activityPageList                                 uintptr
	requestList, requestHint                                         uintptr
	unlockHelp, unlockLabel, unlockPageStatus                        uintptr
	navButtons                                                       [5]uintptr
	overviewCtrls, activityCtrls, requestCtrls, unlockCtrls          []uintptr
	policyCtrls                                                      []uintptr
	filter                                                           = "all"
	searchQuery                                                      string
	visibleEvents                                                    []ipc.TrayEvent
	selectedDevice                                                   ipc.TrayEvent
	uiReady                                                          bool
	currentTab                                                       = tabOverview
	currentDPI                                                       = 96
	layout                                                           tray.Layout
	comctl32                                                         = windows.NewLazySystemDLL("comctl32.dll")
)

type rect struct{ left, top, right, bottom int32 }

type drawItem struct {
	ctlType, ctlID, itemID, itemAction, itemState uint32
	hwndItem, hdc                                 uintptr
	rcItem                                        rect
	itemData                                      uintptr
}

type lvColumn struct {
	mask, fmt, cx             int32
	pszText                   *uint16
	cchTextMax, iSubItem      int32
	iImage, iOrder            int32
	cxMin, cxDefault, cxIdeal int32
}

type lvItem struct {
	mask, iItem, iSubItem uint32
	state, stateMask      uint32
	pszText               *uint16
	cchTextMax, iImage    int32
	lParam                uintptr
	iIndent               int32
	iGroupID              int32
	cColumns              uint32
	puColumns             uintptr
	piColFmt              uintptr
	iGroup                int32
}

type initCC struct{ size, icc uint32 }

func rgb(r, g, b uint8) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }

func font(size, weight int) uintptr {
	scaled := tray.Scale(size, currentDPI)
	return call(gdi32, "CreateFontW", uintptr(int64(-scaled)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, ptr(w("Segoe UI Variable")))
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
	titleFont = font(22, 650)
	bodyFont = font(15, 400)
	smallFont = font(12, 400)
	tabFont = font(14, 600)
	logFont = font(13, 400)
	bgBrush = call(gdi32, "CreateSolidBrush", rgb(15, 17, 21))
	cardBrush = call(gdi32, "CreateSolidBrush", rgb(22, 25, 32))
	editBrush = call(gdi32, "CreateSolidBrush", rgb(22, 25, 32))
	goldBrush = call(gdi32, "CreateSolidBrush", rgb(229, 184, 75))
	sideBrush = call(gdi32, "CreateSolidBrush", rgb(18, 20, 26))
	borderBrush = call(gdi32, "CreateSolidBrush", rgb(38, 43, 53))
	icc := initCC{size: 8, icc: 1}
	call(comctl32, "InitCommonControlsEx", uintptr(unsafe.Pointer(&icc)))
	className := w("PortCrestMainWindow")
	wc := wndClass{instance: instance, wndProc: mainProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), background: bgBrush, icon: icon, smallIcon: iconSmall, class: className}
	wc.size = uint32(unsafe.Sizeof(wc))
	if call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		return
	}
	width, height := tray.Scale(1280, currentDPI), tray.Scale(800, currentDPI)
	mainHwnd = call(user32, "CreateWindowExW", 0, ptr(className), ptr(w("PortCrest")), wsOverlappedWindow|wsClipChildren, 0x80000000, 0x80000000, uintptr(width), uintptr(height), 0, 0, instance, 0)
	if mainHwnd == 0 {
		return
	}
	currentDPI = windowDPI(mainHwnd)
	if icon != 0 {
		mark := ctl(mainHwnd, "STATIC", "", 3, tray.Scale(18, currentDPI), tray.Scale(16, currentDPI), tray.Scale(28, currentDPI), tray.Scale(28, currentDPI), 0)
		call(user32, "SendMessageW", mark, stmSetIcon, icon, 0)
	}
	brandTitle = ctl(mainHwnd, "STATIC", "PortCrest", 0, 0, 0, 10, 10, 0)
	call(user32, "SendMessageW", brandTitle, wmSetFont, titleFont, 1)
	versionLabel = ctl(mainHwnd, "STATIC", brand.Load().Version, 0, 0, 0, 10, 10, 0)
	call(user32, "SendMessageW", versionLabel, wmSetFont, smallFont, 1)
	navButtons[0] = navButton(mainHwnd, "Overview", idTabOverview)
	navButtons[1] = navButton(mainHwnd, "Activity Log", idTabActivity)
	navButtons[2] = navButton(mainHwnd, "Access Requests", idTabRequest)
	navButtons[3] = navButton(mainHwnd, "Offline Unlock", idTabUnlock)
	navButtons[4] = navButton(mainHwnd, "Policy Details", idTabPolicy)
	hostLabel = ctl(mainHwnd, "STATIC", "This computer", 0, 0, 0, 10, 10, 0)
	endpointLabel = ctl(mainHwnd, "STATIC", "ep_…", 0, 0, 0, 10, 10, 0)
	enrollLabel = ctl(mainHwnd, "STATIC", "● Not enrolled", 0, 0, 0, 10, 10, 0)
	button(mainHwnd, "Copy", 0, 0, 10, 10, idCopyID)

	titleLabel = ctl(mainHwnd, "STATIC", "Overview", 0, 0, 0, 10, 10, 0)
	call(user32, "SendMessageW", titleLabel, wmSetFont, titleFont, 1)
	subtitleLabel = ctl(mainHwnd, "STATIC", "Waiting for policy", 0, 0, 0, 10, 10, 0)
	modeLabel = ctl(mainHwnd, "STATIC", "Connecting...", 0, 0, 0, 10, 10, 0)
	button(mainHwnd, "Sync policy", 0, 0, 10, 10, idSyncNow)
	button(mainHwnd, "Export", 0, 0, 10, 10, idExport)

	kpiNames := []string{"USB POSTURE", "TEMP ACCESS", "LAST SYNC"}
	for i := 0; i < 3; i++ {
		kpiTitle[i] = track(&overviewCtrls, ctl(mainHwnd, "STATIC", kpiNames[i], 0, 0, 0, 10, 10, 0))
		kpiValue[i] = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "—", 0, 0, 0, 10, 10, 0))
		call(user32, "SendMessageW", kpiValue[i], wmSetFont, titleFont, 1)
		kpiHint[i] = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "", 0, 0, 0, 10, 10, 0))
	}
	searchEdit = track(&overviewCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idSearch))
	track(&overviewCtrls, navButton(mainHwnd, "All", idFilterAll))
	track(&overviewCtrls, navButton(mainHwnd, "Blocked", idFilterBlocked))
	track(&overviewCtrls, navButton(mainHwnd, "Allowed", idFilterAllowed))
	activityList = track(&overviewCtrls, ctl(mainHwnd, "SysListView32", "", lvsReport|lvsSingleSel|lvsShowSelAlways|wsTabstop, 0, 0, 10, 10, idActivity))
	setupListColumns(activityList)

	track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Request USB access", 0, 0, 0, 10, 10, 0))
	deviceNameLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "Select a device", 0, 0, 0, 10, 10, 0))
	deviceMetaLabel = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "VID/PID/SN appear after you pick a row.", 0, 0, 0, 10, 10, 0))
	track(&overviewCtrls, navButton(mainHwnd, "Request USB Exception", idOpenWizard))
	requestStatus = track(&overviewCtrls, ctl(mainHwnd, "STATIC", "", 0, 0, 0, 10, 10, 0))

	activitySearch = track(&activityCtrls, edit(mainHwnd, "", 0, 0, 10, 10, idActivitySearch))
	track(&activityCtrls, navButton(mainHwnd, "All", idActivityFilterAll))
	track(&activityCtrls, navButton(mainHwnd, "Blocked", idActivityFilterBlocked))
	track(&activityCtrls, navButton(mainHwnd, "Allowed", idActivityFilterAllowed))
	activityPageList = track(&activityCtrls, ctl(mainHwnd, "SysListView32", "", lvsReport|lvsSingleSel|lvsShowSelAlways|wsTabstop, 0, 0, 10, 10, idActivityPage))
	setupListColumns(activityPageList)

	requestHint = track(&requestCtrls, ctl(mainHwnd, "STATIC", "Recent requests from this computer.", 0, 0, 0, 10, 10, 0))
	requestList = track(&requestCtrls, ctl(mainHwnd, "LISTBOX", "", wsBorder|wsVScroll|wsTabstop, 0, 0, 10, 10, idRequestList))
	track(&requestCtrls, navButton(mainHwnd, "Request USB Exception", idRequestOpen))

	unlockHelp = track(&unlockCtrls, ctl(mainHwnd, "STATIC", "Enter the one-time offline unlock code from your administrator.", 0, 0, 0, 10, 10, 0))
	unlockLabel = track(&unlockCtrls, ctl(mainHwnd, "STATIC", "Offline unlock code", 0, 0, 0, 10, 10, 0))
	unlockEdit = track(&unlockCtrls, ctl(mainHwnd, "EDIT", "", wsBorder|wsTabstop|esAutoHScroll|esPassword, 0, 0, 10, 10, idUnlockPage))
	call(user32, "SendMessageW", unlockEdit, wmSetFont, bodyFont, 1)
	track(&unlockCtrls, navButton(mainHwnd, "Apply unlock code", idApplyUnlockPage))
	unlockPageStatus = track(&unlockCtrls, ctl(mainHwnd, "STATIC", "", 0, 0, 0, 10, 10, 0))
	unlockStatus = unlockPageStatus

	policyDetail = track(&policyCtrls, ctl(mainHwnd, "STATIC", "Policy details appear after the first sync.", 0, 0, 0, 10, 10, 0))

	statusLabel = ctl(mainHwnd, "STATIC", "● Waiting for policy.", 0, 0, 0, 10, 10, 0)
	uiReady = true
	layoutMain()
	showTab(tabOverview)
	refreshMain()
}

func track(group *[]uintptr, hwnd uintptr) uintptr {
	*group = append(*group, hwnd)
	return hwnd
}

func ctl(parent uintptr, kind, text string, style uint32, x, y, width, height, id int) uintptr {
	h := call(user32, "CreateWindowExW", 0, ptr(w(kind)), ptr(w(text)), uintptr(style|wsChild|wsVisible), uintptr(x), uintptr(y), uintptr(width), uintptr(height), parent, uintptr(id), 0, 0)
	call(user32, "SendMessageW", h, wmSetFont, bodyFont, 1)
	return h
}

func button(parent uintptr, text string, x, y, width, height, id int) uintptr {
	return ctl(parent, "BUTTON", text, wsTabstop, x, y, width, height, id)
}

func navButton(parent uintptr, text string, id int) uintptr {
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

func boxAt(x, y, w, h int) tray.Box {
	return tray.Box{Left: x, Top: y, Right: x + w, Bottom: y + h, Width: w, Height: h}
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
	move(brandTitle, layout.Brand)
	move(versionLabel, layout.Version)
	for i, nav := range layout.Nav {
		move(navButtons[i], nav)
	}
	move(hostLabel, boxAt(layout.EndpointCard.Left+tray.Scale(12, currentDPI), layout.EndpointCard.Top+tray.Scale(10, currentDPI), layout.EndpointCard.Width-tray.Scale(24, currentDPI), tray.Scale(20, currentDPI)))
	move(endpointLabel, boxAt(layout.EndpointCard.Left+tray.Scale(12, currentDPI), layout.EndpointCard.Top+tray.Scale(34, currentDPI), layout.EndpointCard.Width-tray.Scale(48, currentDPI), tray.Scale(20, currentDPI)))
	move(enrollLabel, boxAt(layout.EndpointCard.Left+tray.Scale(12, currentDPI), layout.EndpointCard.Top+tray.Scale(58, currentDPI), layout.EndpointCard.Width-tray.Scale(24, currentDPI), tray.Scale(20, currentDPI)))
	move(findButton(idCopyID), layout.CopyID)
	move(titleLabel, layout.Title)
	move(subtitleLabel, layout.Subtitle)
	move(modeLabel, layout.Mode)
	move(findButton(idSyncNow), layout.Sync)
	move(findButton(idExport), layout.Export)
	placeOverview()
	placePages()
	move(statusLabel, boxAt(layout.StatusBar.Left+layout.Margin, layout.StatusBar.Top+tray.Scale(8, currentDPI), layout.StatusBar.Width-2*layout.Margin, tray.Scale(20, currentDPI)))
}

func findButton(id int) uintptr { return call(user32, "GetDlgItem", mainHwnd, uintptr(id)) }

func placeOverview() {
	for i := 0; i < 3; i++ {
		card := layout.KPI[i]
		move(kpiTitle[i], boxAt(card.Left+tray.Scale(14, currentDPI), card.Top+tray.Scale(10, currentDPI), card.Width-tray.Scale(28, currentDPI), tray.Scale(16, currentDPI)))
		move(kpiValue[i], boxAt(card.Left+tray.Scale(14, currentDPI), card.Top+tray.Scale(30, currentDPI), card.Width-tray.Scale(28, currentDPI), tray.Scale(28, currentDPI)))
		move(kpiHint[i], boxAt(card.Left+tray.Scale(14, currentDPI), card.Top+tray.Scale(62, currentDPI), card.Width-tray.Scale(28, currentDPI), tray.Scale(18, currentDPI)))
	}
	move(searchEdit, layout.Search)
	move(findButton(idFilterAll), layout.FilterAll)
	move(findButton(idFilterBlocked), layout.FilterBlocked)
	move(findButton(idFilterAllowed), layout.FilterAllowed)
	move(activityList, layout.Activity)
	move(deviceNameLabel, boxAt(layout.DeviceBox.Left, layout.DeviceBox.Top, layout.DeviceBox.Width, tray.Scale(22, currentDPI)))
	move(deviceMetaLabel, boxAt(layout.DeviceBox.Left, layout.DeviceBox.Top+tray.Scale(24, currentDPI), layout.DeviceBox.Width, tray.Scale(36, currentDPI)))
	move(findButton(idOpenWizard), boxAt(layout.Quick.Left+tray.Scale(16, currentDPI), layout.DeviceBox.Bottom+tray.Scale(16, currentDPI), layout.Quick.Width-tray.Scale(32, currentDPI), tray.Scale(36, currentDPI)))
	move(requestStatus, boxAt(layout.Quick.Left+tray.Scale(16, currentDPI), layout.Quick.Bottom-tray.Scale(48, currentDPI), layout.Quick.Width-tray.Scale(32, currentDPI), tray.Scale(36, currentDPI)))
	fitListColumns(activityList, layout.Activity.Width)
}

func placePages() {
	body := layout.PageBody
	if body.Width <= 0 {
		body = boxAt(layout.Sidebar.Right+layout.Margin, tray.Scale(88, currentDPI), layout.Width-layout.Sidebar.Right-2*layout.Margin, layout.StatusBar.Top-tray.Scale(108, currentDPI))
	}
	search := boxAt(body.Left, body.Top, tray.Scale(220, currentDPI), tray.Scale(32, currentDPI))
	all := boxAt(search.Right+layout.Gap, body.Top, tray.Scale(56, currentDPI), tray.Scale(32, currentDPI))
	blocked := boxAt(all.Right+tray.Scale(6, currentDPI), body.Top, tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	allowed := boxAt(blocked.Right+tray.Scale(6, currentDPI), body.Top, tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	move(activitySearch, search)
	move(findButton(idActivityFilterAll), all)
	move(findButton(idActivityFilterBlocked), blocked)
	move(findButton(idActivityFilterAllowed), allowed)
	list := boxAt(body.Left, search.Bottom+layout.Gap, body.Width, body.Bottom-search.Bottom-layout.Gap)
	move(activityPageList, list)
	fitListColumns(activityPageList, list.Width)

	move(requestHint, boxAt(body.Left, body.Top, body.Width, tray.Scale(22, currentDPI)))
	move(requestList, boxAt(body.Left, body.Top+tray.Scale(30, currentDPI), body.Width, body.Height-tray.Scale(86, currentDPI)))
	move(findButton(idRequestOpen), boxAt(body.Left, body.Bottom-tray.Scale(40, currentDPI), tray.Scale(220, currentDPI), tray.Scale(36, currentDPI)))

	move(unlockHelp, boxAt(body.Left, body.Top, body.Width, tray.Scale(40, currentDPI)))
	move(unlockLabel, boxAt(body.Left, body.Top+tray.Scale(52, currentDPI), body.Width, tray.Scale(20, currentDPI)))
	move(unlockEdit, boxAt(body.Left, body.Top+tray.Scale(76, currentDPI), tray.Scale(320, currentDPI), tray.Scale(32, currentDPI)))
	move(findButton(idApplyUnlockPage), boxAt(body.Left, body.Top+tray.Scale(120, currentDPI), tray.Scale(200, currentDPI), tray.Scale(36, currentDPI)))
	move(unlockPageStatus, boxAt(body.Left, body.Top+tray.Scale(168, currentDPI), body.Width, tray.Scale(40, currentDPI)))

	if policyDetail != 0 {
		move(policyDetail, body)
	}
}

func showTab(tab int) {
	currentTab = tab
	setGroupVisible(overviewCtrls, tab == tabOverview)
	setGroupVisible(activityCtrls, tab == tabActivity)
	setGroupVisible(requestCtrls, tab == tabRequest)
	setGroupVisible(unlockCtrls, tab == tabUnlock)
	setGroupVisible(policyCtrls, tab == tabPolicy)
	titles := []string{"Overview", "Activity Log", "Access Requests", "Offline Unlock", "Policy Details"}
	if tab >= 0 && tab < len(titles) {
		setText(titleLabel, titles[tab])
	}
	if tab != tabOverview {
		setText(subtitleLabel, "")
	}
	for _, hwnd := range navButtons {
		call(user32, "InvalidateRect", hwnd, 0, 1)
	}
	call(user32, "InvalidateRect", mainHwnd, 0, 1)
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
	showTab(tabOverview)
	openRequestWizard()
}

func focusUnlock() {
	showTab(tabUnlock)
	if unlockEdit != 0 {
		call(user32, "SetFocus", unlockEdit)
	}
}

func setBanner(text string) { setText(statusLabel, text) }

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
	if view.Enrolled {
		setText(enrollLabel, "● Enrolled")
	} else {
		setText(enrollLabel, "● Not enrolled")
	}
	sub := emptyDash(view.PolicyName)
	if view.PolicyVersion > 0 {
		sub = fmt.Sprintf("%s · v%d", emptyDash(view.PolicyName), view.PolicyVersion)
	}
	if view.RuleSummary != "" {
		sub = view.RuleSummary
	}
	if currentTab == tabOverview {
		setText(subtitleLabel, sub)
	}
	setText(kpiValue[0], tray.PostureLabel(view))
	if view.DryRun {
		setText(kpiHint[0], "Default policy · Dry-Run")
	} else {
		setText(kpiHint[0], "Default policy")
	}
	if len(view.Grants) == 0 {
		setText(kpiValue[1], "None active")
		setText(kpiHint[1], "Temporary access")
	} else {
		setText(kpiValue[1], fmt.Sprintf("%d active", len(view.Grants)))
		setText(kpiHint[1], tray.FormatLocalTime(view.Grants[0].ExpiresAt))
	}
	setText(kpiValue[2], tray.FormatLocalTime(view.LastSyncAt))
	setText(kpiHint[2], emptyDash(view.SyncStatus))
	if view.Reconnecting {
		setText(statusLabel, "● Reconnecting… showing last USB snapshot.")
	} else if view.PolicyVersion > 0 {
		setText(statusLabel, fmt.Sprintf("● Policy applied. Version %d.", view.PolicyVersion))
	} else if view.Connected && !view.Enrolled {
		setText(statusLabel, "● This computer is not enrolled.")
	} else {
		setText(statusLabel, "● Waiting for policy.")
	}
	setText(policyDetail, tray.PolicyDetailsText(view))
	setText(unlockHelp, tray.UnlockHelp(view))
	fillActivity(view)
	fillRequests(view)
	call(user32, "InvalidateRect", mainHwnd, 0, 1)
}

func emptyDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}

func fillActivity(view tray.View) {
	visibleEvents = tray.SearchEvents(tray.FilterEvents(view.Events, filter), searchQuery)
	fillList(activityList, visibleEvents)
	fillList(activityPageList, visibleEvents)
}

func fillList(list uintptr, events []ipc.TrayEvent) {
	if list == 0 {
		return
	}
	call(user32, "SendMessageW", list, lvmDeleteAllItems, 0, 0)
	if len(events) == 0 {
		insertActivityRow(list, 0, "No USB activity recorded yet on this computer.", "", "", "", "")
		return
	}
	for i, event := range events {
		name := strings.TrimSpace(event.Name)
		if name == "" {
			name = "USB device"
		}
		ids := strings.TrimSpace(event.VendorID + ":" + event.ProductID)
		if event.Serial != "" {
			ids += "  " + event.Serial
		}
		_, _, _, action, match := tray.EventColumns(event)
		insertActivityRow(list, i, name, ids, action, match, tray.FormatLocalTime(event.ObservedAt))
	}
}

func fillRequests(view tray.View) {
	if requestList == 0 {
		return
	}
	call(user32, "SendMessageW", requestList, 0x0184, 0, 0)
	for _, row := range tray.RequestRows(view.Requests) {
		call(user32, "SendMessageW", requestList, 0x0180, 0, ptr(w(row)))
	}
}

func setupListColumns(list uintptr) {
	if list == 0 {
		return
	}
	call(user32, "SendMessageW", list, lvmSetExtStyle, 0, lvsExFullRowSelect)
	call(user32, "SendMessageW", list, lvmSetBkColor, 0, rgb(22, 25, 32))
	call(user32, "SendMessageW", list, lvmSetTextBkColor, 0, rgb(22, 25, 32))
	call(user32, "SendMessageW", list, lvmSetTextColor, 0, rgb(243, 244, 246))
	headers := []string{"DEVICE", "HARDWARE ID", "STATUS", "POLICY / CONTEXT", "TIME"}
	widths := tray.ActivityColumnWidths(tray.Scale(640, currentDPI), currentDPI)
	for i, header := range headers {
		col := lvColumn{mask: lvcfFmtWidthText, cx: int32(widths[i]), pszText: w(header)}
		call(user32, "SendMessageW", list, lvmInsertColumn, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
}

func fitListColumns(list uintptr, width int) {
	if list == 0 || width <= 0 {
		return
	}
	cols := tray.ActivityColumnWidths(width, currentDPI)
	for i, col := range cols {
		call(user32, "SendMessageW", list, lvmSetColumnWidth, uintptr(i), uintptr(col))
	}
}

func insertActivityRow(list uintptr, index int, device, hardware, status, policy, when string) {
	item := lvItem{mask: lvifText, iItem: uint32(index), pszText: w(device)}
	call(user32, "SendMessageW", list, lvmInsertItem, 0, uintptr(unsafe.Pointer(&item)))
	setActivityText(list, index, 1, hardware)
	setActivityText(list, index, 2, status)
	setActivityText(list, index, 3, policy)
	setActivityText(list, index, 4, when)
}

func setActivityText(list uintptr, index, sub int, text string) {
	item := lvItem{iSubItem: uint32(sub), pszText: w(text)}
	call(user32, "SendMessageW", list, lvmSetItemText, uintptr(index), uintptr(unsafe.Pointer(&item)))
}

func selectedEvent() (ipc.TrayEvent, bool) {
	list := activityList
	if currentTab == tabActivity {
		list = activityPageList
	}
	index := int(int32(call(user32, "SendMessageW", list, lvmGetNextItem, ^uintptr(0), lvniSelected)))
	if index < 0 || index >= len(visibleEvents) {
		return ipc.TrayEvent{}, false
	}
	return visibleEvents[index], true
}

func applySelectedDevice() {
	event, ok := selectedEvent()
	if !ok {
		return
	}
	selectedDevice = event
	name := strings.TrimSpace(event.Name)
	if name == "" {
		name = "USB device"
	}
	setText(deviceNameLabel, name)
	setText(deviceMetaLabel, fmt.Sprintf("VID %s  PID %s  SN %s", emptyDash(event.VendorID), emptyDash(event.ProductID), emptyDash(event.Serial)))
}

func applyUnlock() {
	code := strings.TrimSpace(getText(unlockEdit))
	if code == "" {
		setText(unlockPageStatus, "Enter the one-time offline unlock code.")
		return
	}
	if selectedDevice.VendorID == "" {
		applySelectedDevice()
	}
	resp, err := ipc.Call("", ipc.Request{
		Op: "unlock", Code: code,
		VendorID: selectedDevice.VendorID, ProductID: selectedDevice.ProductID,
		Serial: selectedDevice.Serial, ClassName: emptyDashClass(selectedDevice.Class),
		Name: selectedDevice.Name,
	})
	setText(unlockEdit, "")
	if err != nil {
		setText(unlockPageStatus, "Unlock code was not accepted: "+err.Error())
		return
	}
	until := resp.ExpiresAt
	if until == "" {
		until = resp.Detail
	}
	setText(unlockPageStatus, "Device unlocked until "+until)
	refreshMain()
}

func emptyDashClass(value string) string {
	if strings.TrimSpace(value) == "" {
		return "storage"
	}
	return value
}

func copyEndpointID() {
	text := strings.TrimSpace(getText(endpointLabel))
	if text == "" || text == "—" {
		return
	}
	if err := setClipboard(text); err != nil {
		setBanner("Could not copy the endpoint ID.")
		return
	}
	setBanner("Endpoint ID copied.")
}

func setClipboard(text string) error {
	if call(user32, "OpenClipboard", mainHwnd) == 0 {
		return fmt.Errorf("clipboard busy")
	}
	defer call(user32, "CloseClipboard")
	call(user32, "EmptyClipboard")
	utf, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	bytes := len(utf) * 2
	handle := call(kernel, "GlobalAlloc", 0x0002, uintptr(bytes))
	if handle == 0 {
		return fmt.Errorf("alloc")
	}
	locked := call(kernel, "GlobalLock", handle)
	if locked == 0 {
		return fmt.Errorf("lock")
	}
	copy((*[1 << 20]uint16)(unsafe.Pointer(locked))[:len(utf):len(utf)], utf)
	call(kernel, "GlobalUnlock", handle)
	if call(user32, "SetClipboardData", 13, handle) == 0 {
		return fmt.Errorf("set")
	}
	return nil
}

func csvCell(value string) string {
	if value != "" {
		switch value[0] {
		case '=', '+', '-', '@', '\t', '\r':
			value = "'" + value
		}
	}
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func exportActivity() {
	dir := os.TempDir()
	path := filepath.Join(dir, "portcrest-activity.csv")
	var b strings.Builder
	b.WriteString("device,hardware,status,policy,time\n")
	for _, event := range visibleEvents {
		b.WriteString(strings.Join([]string{
			csvCell(event.Name),
			csvCell(event.VendorID + ":" + event.ProductID),
			csvCell(event.Action),
			csvCell(event.PolicyName),
			csvCell(event.ObservedAt),
		}, ","))
		b.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		setBanner("Could not export activity.")
		return
	}
	call(shell32, "ShellExecuteW", mainHwnd, ptr(w("open")), ptr(w(path)), 0, 0, 1)
}

func drawOwner(item *drawItem) {
	if item == nil {
		return
	}
	active := false
	for i, hwnd := range navButtons {
		if hwnd == item.hwndItem && currentTab == i {
			active = true
		}
	}
	if item.ctlID == idFilterAll && filter == "all" || item.ctlID == idFilterBlocked && filter == "blocked" || item.ctlID == idFilterAllowed && filter == "allowed" {
		active = true
	}
	if item.ctlID == idActivityFilterAll && filter == "all" || item.ctlID == idActivityFilterBlocked && filter == "blocked" || item.ctlID == idActivityFilterAllowed && filter == "allowed" {
		active = true
	}
	if item.ctlID == idWizRead && wizardAccess == "read" || item.ctlID == idWizWrite && wizardAccess == "write" || item.ctlID == idWizBypass && wizardAccess == "bypass" {
		active = true
	}
	if item.ctlID == idWizDur15 && wizardMinutes == 15 || item.ctlID == idWizDur30 && wizardMinutes == 30 || item.ctlID == idWizDur60 && wizardMinutes == 60 || item.ctlID == idWizDur4h && wizardMinutes == 240 {
		active = true
	}
	if item.ctlID == idWizDurCustom && wizardMinutes != 15 && wizardMinutes != 30 && wizardMinutes != 60 && wizardMinutes != 240 {
		active = true
	}
	if item.ctlID == idWizSerial && wizardScope == "serial" || item.ctlID == idWizModel && wizardScope == "model" {
		active = true
	}
	primary := item.ctlID == idApplyUnlockPage || item.ctlID == idOpenWizard || item.ctlID == idRequestOpen || item.ctlID == idWizNext
	brush := cardBrush
	text := rgb(243, 244, 246)
	if active || primary {
		brush = goldBrush
		text = rgb(15, 17, 21)
	}
	roundFill(item.hdc, item.rcItem, brush, tray.Scale(10, currentDPI))
	call(gdi32, "SetBkMode", item.hdc, 1)
	call(gdi32, "SetTextColor", item.hdc, text)
	call(gdi32, "SelectObject", item.hdc, tabFont)
	label := windows.StringToUTF16(getText(item.hwndItem))
	if len(label) > 0 {
		call(user32, "DrawTextW", item.hdc, uintptr(unsafe.Pointer(&label[0])), uintptr(len(label)-1), uintptr(unsafe.Pointer(&item.rcItem)), 0x25)
	}
}

func roundFill(hdc uintptr, rc rect, brush uintptr, radius int) {
	pen := call(gdi32, "CreatePen", 0, 1, rgb(38, 43, 53))
	oldBrush := call(gdi32, "SelectObject", hdc, brush)
	oldPen := call(gdi32, "SelectObject", hdc, pen)
	call(gdi32, "RoundRect", hdc, uintptr(rc.left), uintptr(rc.top), uintptr(rc.right), uintptr(rc.bottom), uintptr(radius), uintptr(radius))
	call(gdi32, "SelectObject", hdc, oldBrush)
	call(gdi32, "SelectObject", hdc, oldPen)
	call(gdi32, "DeleteObject", pen)
}

func paintChrome(hdc uintptr) {
	if layout.Width == 0 {
		return
	}
	side := rect{0, 0, int32(layout.Sidebar.Right), int32(layout.Height)}
	call(user32, "FillRect", hdc, uintptr(unsafe.Pointer(&side)), sideBrush)
	if currentTab == tabOverview {
		for _, card := range layout.KPI {
			roundFill(hdc, rect{int32(card.Left), int32(card.Top), int32(card.Right), int32(card.Bottom)}, cardBrush, tray.Scale(12, currentDPI))
		}
		roundFill(hdc, rect{int32(layout.Quick.Left), int32(layout.Quick.Top), int32(layout.Quick.Right), int32(layout.Quick.Bottom)}, cardBrush, tray.Scale(12, currentDPI))
		roundFill(hdc, rect{int32(layout.EndpointCard.Left), int32(layout.EndpointCard.Top), int32(layout.EndpointCard.Right), int32(layout.EndpointCard.Bottom)}, cardBrush, tray.Scale(12, currentDPI))
	}
	bar := rect{int32(layout.StatusBar.Left), int32(layout.StatusBar.Top), int32(layout.StatusBar.Right), int32(layout.StatusBar.Bottom)}
	call(user32, "FillRect", hdc, uintptr(unsafe.Pointer(&bar)), cardBrush)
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
		drawOwner((*drawItem)(unsafe.Pointer(lp)))
		return 1
	case wmEraseBkgnd:
		var rc rect
		call(user32, "GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
		call(user32, "FillRect", wp, uintptr(unsafe.Pointer(&rc)), bgBrush)
		paintChrome(wp)
		return 1
	case wmCtlColorStatic, wmCtlColorBtn:
		call(gdi32, "SetTextColor", wp, rgb(243, 244, 246))
		call(gdi32, "SetBkMode", wp, 1)
		if lp == subtitleLabel || lp == deviceMetaLabel || lp == requestStatus || lp == unlockStatus || lp == unlockHelp || lp == requestHint || lp == kpiTitle[0] || lp == kpiTitle[1] || lp == kpiTitle[2] || lp == kpiHint[0] || lp == kpiHint[1] || lp == kpiHint[2] {
			call(gdi32, "SetTextColor", wp, rgb(156, 163, 175))
		}
		if lp == versionLabel || lp == modeLabel {
			call(gdi32, "SetTextColor", wp, rgb(229, 184, 75))
		}
		if lp == enrollLabel || lp == statusLabel {
			call(gdi32, "SetTextColor", wp, rgb(34, 197, 94))
		}
		if lp == hostLabel || lp == endpointLabel || lp == enrollLabel {
			return cardBrush
		}
		return bgBrush
	case wmCtlColorEdit:
		call(gdi32, "SetTextColor", wp, rgb(243, 244, 246))
		call(gdi32, "SetBkColor", wp, rgb(22, 25, 32))
		return editBrush
	case wmNotify:
		applySelectedDevice()
		return 0
	case wmCommand:
		id := wp & 0xffff
		notify := (wp >> 16) & 0xffff
		switch id {
		case idSyncNow:
			syncPolicy()
		case idExport:
			exportActivity()
		case idCopyID:
			copyEndpointID()
		case idTabOverview:
			showTab(tabOverview)
		case idTabActivity:
			showTab(tabActivity)
		case idTabRequest:
			showTab(tabRequest)
		case idTabUnlock:
			showTab(tabUnlock)
		case idTabPolicy:
			showTab(tabPolicy)
		case idFilterAll, idActivityFilterAll:
			filter = "all"
			fillActivity(latest)
		case idFilterBlocked, idActivityFilterBlocked:
			filter = "blocked"
			fillActivity(latest)
		case idFilterAllowed, idActivityFilterAllowed:
			filter = "allowed"
			fillActivity(latest)
		case idApplyUnlockPage:
			applyUnlock()
		case idOpenWizard, idRequestOpen:
			openRequestWizard()
		case idSearch:
			if notify == enChange {
				searchQuery = getText(searchEdit)
				fillActivity(latest)
			}
		case idActivitySearch:
			if notify == enChange {
				searchQuery = getText(activitySearch)
				fillActivity(latest)
			}
		}
		for _, hwnd := range []uintptr{findButton(idFilterAll), findButton(idFilterBlocked), findButton(idFilterAllowed), findButton(idActivityFilterAll), findButton(idActivityFilterBlocked), findButton(idActivityFilterAllowed)} {
			call(user32, "InvalidateRect", hwnd, 0, 1)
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
