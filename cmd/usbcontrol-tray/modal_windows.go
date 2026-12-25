//go:build windows

package main

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/tray"
)

const (
	idWizBack     = 3101
	idWizNext     = 3102
	idWizChange   = 3103
	idWizRead     = 3110
	idWizWrite    = 3111
	idWizBypass   = 3112
	idWizDur15    = 3120
	idWizDur30    = 3121
	idWizDur60    = 3122
	idWizDur4h    = 3123
	idWizDurCustom = 3124
	idWizSerial   = 3130
	idWizModel    = 3131
	idWizReason   = 3140
	idWizCustom   = 3141
	idWizUnlock   = 3142
	idWizDevices  = 3150
)

var (
	wizardHwnd                          uintptr
	wizardProcRef                       = syscall.NewCallback(wizardWndProc)
	wizardStep                          = 1
	wizardAccess                        = "write"
	wizardScope                         = "serial"
	wizardMinutes                       = 60
	wizardDevices                       []ipc.TrayEvent
	wizardList, wizardReason, wizardCustom uintptr
	wizardTitle, wizardBody, wizardDevice  uintptr
	wizardClassReady                    bool
)

func openRequestWizard() {
	if wizardHwnd != 0 {
		call(user32, "ShowWindow", wizardHwnd, swShow)
		call(user32, "SetForegroundWindow", wizardHwnd)
		return
	}
	instance := call(kernel, "GetModuleHandleW", 0)
	if !wizardClassReady {
		className := w("PortCrestRequestWizard")
		wc := wndClass{instance: instance, wndProc: wizardProcRef, cursor: call(user32, "LoadCursorW", 0, 32512), background: bgBrush, icon: icon, smallIcon: iconSmall, class: className}
		wc.size = uint32(unsafe.Sizeof(wc))
		call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc)))
		wizardClassReady = true
	}
	width, height := tray.Scale(720, currentDPI), tray.Scale(560, currentDPI)
	wizardHwnd = call(user32, "CreateWindowExW", 0, ptr(w("PortCrestRequestWizard")), ptr(w("Request USB Exception")), wsOverlappedWindow|wsClipChildren, 0x80000000, 0x80000000, uintptr(width), uintptr(height), mainHwnd, 0, instance, 0)
	if wizardHwnd == 0 {
		return
	}
	wizardStep = 1
	if selectedDevice.VendorID != "" || selectedDevice.Name != "" {
		wizardStep = 2
	}
	wizardTitle = ctl(wizardHwnd, "STATIC", "1 Select Device  →  2 Access & Duration  →  3 Justification  →  4 Review & Submit", 0, tray.Scale(24, currentDPI), tray.Scale(18, currentDPI), tray.Scale(660, currentDPI), tray.Scale(22, currentDPI), 0)
	wizardDevice = ctl(wizardHwnd, "STATIC", wizardDeviceText(), 0, tray.Scale(24, currentDPI), tray.Scale(52, currentDPI), tray.Scale(520, currentDPI), tray.Scale(48, currentDPI), 0)
	navButton(wizardHwnd, "Change", idWizChange)
	wizardList = ctl(wizardHwnd, "LISTBOX", "", wsBorder|wsVScroll|0x0001|wsTabstop, tray.Scale(24, currentDPI), tray.Scale(110, currentDPI), tray.Scale(660, currentDPI), tray.Scale(300, currentDPI), idWizDevices)
	fillWizardDevices()
	navButton(wizardHwnd, "Read-Only", idWizRead)
	navButton(wizardHwnd, "Read & Write", idWizWrite)
	navButton(wizardHwnd, "Device Class Bypass", idWizBypass)
	navButton(wizardHwnd, "15m", idWizDur15)
	navButton(wizardHwnd, "30m", idWizDur30)
	navButton(wizardHwnd, "60m", idWizDur60)
	navButton(wizardHwnd, "4h", idWizDur4h)
	navButton(wizardHwnd, "Custom", idWizDurCustom)
	wizardCustom = edit(wizardHwnd, "90", tray.Scale(24, currentDPI), tray.Scale(300, currentDPI), tray.Scale(80, currentDPI), tray.Scale(28, currentDPI), idWizCustom)
	navButton(wizardHwnd, "This serial only", idWizSerial)
	navButton(wizardHwnd, "VID:PID model", idWizModel)
	wizardReason = edit(wizardHwnd, "", tray.Scale(24, currentDPI), tray.Scale(160, currentDPI), tray.Scale(660, currentDPI), tray.Scale(32, currentDPI), idWizReason)
	wizardBody = ctl(wizardHwnd, "STATIC", "", 0, tray.Scale(24, currentDPI), tray.Scale(110, currentDPI), tray.Scale(660, currentDPI), tray.Scale(280, currentDPI), 0)
	navButton(wizardHwnd, "Have an offline unlock code?", idWizUnlock)
	navButton(wizardHwnd, "Back", idWizBack)
	navButton(wizardHwnd, "Continue", idWizNext)
	layoutWizard()
	showWizardStep()
	call(user32, "ShowWindow", wizardHwnd, swShow)
}

func wizardDeviceText() string {
	name := strings.TrimSpace(selectedDevice.Name)
	if name == "" {
		name = "No device selected"
	}
	return fmt.Sprintf("%s\nVID %s  PID %s  SN %s", name, emptyDash(selectedDevice.VendorID), emptyDash(selectedDevice.ProductID), emptyDash(selectedDevice.Serial))
}

func fillWizardDevices() {
	wizardDevices = nil
	call(user32, "SendMessageW", wizardList, 0x0184, 0, 0) // LB_RESETCONTENT
	seen := map[string]bool{}
	for _, event := range latest.Events {
		key := event.VendorID + "|" + event.ProductID + "|" + event.Serial + "|" + event.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		wizardDevices = append(wizardDevices, event)
		label := strings.TrimSpace(event.Name)
		if label == "" {
			label = "USB device"
		}
		call(user32, "SendMessageW", wizardList, 0x0180, 0, ptr(w(label+"  "+event.VendorID+":"+event.ProductID)))
	}
}

func layoutWizard() {
	if wizardHwnd == 0 {
		return
	}
	moveOn(wizardHwnd, findWizard(idWizChange), tray.Scale(560, currentDPI), tray.Scale(56, currentDPI), tray.Scale(120, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizRead), tray.Scale(24, currentDPI), tray.Scale(120, currentDPI), tray.Scale(200, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizWrite), tray.Scale(236, currentDPI), tray.Scale(120, currentDPI), tray.Scale(200, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizBypass), tray.Scale(448, currentDPI), tray.Scale(120, currentDPI), tray.Scale(220, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur15), tray.Scale(24, currentDPI), tray.Scale(200, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur30), tray.Scale(112, currentDPI), tray.Scale(200, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur60), tray.Scale(200, currentDPI), tray.Scale(200, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur4h), tray.Scale(288, currentDPI), tray.Scale(200, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDurCustom), tray.Scale(376, currentDPI), tray.Scale(200, currentDPI), tray.Scale(90, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizSerial), tray.Scale(24, currentDPI), tray.Scale(360, currentDPI), tray.Scale(160, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizModel), tray.Scale(196, currentDPI), tray.Scale(360, currentDPI), tray.Scale(160, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizUnlock), tray.Scale(24, currentDPI), tray.Scale(470, currentDPI), tray.Scale(240, currentDPI), tray.Scale(28, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizBack), tray.Scale(400, currentDPI), tray.Scale(500, currentDPI), tray.Scale(100, currentDPI), tray.Scale(34, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizNext), tray.Scale(512, currentDPI), tray.Scale(500, currentDPI), tray.Scale(160, currentDPI), tray.Scale(34, currentDPI))
}

func moveOn(parent, hwnd uintptr, x, y, w, h int) {
	if hwnd != 0 {
		call(user32, "MoveWindow", hwnd, uintptr(x), uintptr(y), uintptr(w), uintptr(h), 1)
	}
	_ = parent
}

func findWizard(id int) uintptr { return call(user32, "GetDlgItem", wizardHwnd, uintptr(id)) }

func showWizardStep() {
	show := func(hwnd uintptr, visible bool) {
		cmd := uintptr(swHide)
		if visible {
			cmd = swShow
		}
		if hwnd != 0 {
			call(user32, "ShowWindow", hwnd, cmd)
		}
	}
	show(wizardList, wizardStep == 1)
	show(findWizard(idWizRead), wizardStep == 2)
	show(findWizard(idWizWrite), wizardStep == 2)
	show(findWizard(idWizBypass), wizardStep == 2)
	show(findWizard(idWizDur15), wizardStep == 2)
	show(findWizard(idWizDur30), wizardStep == 2)
	show(findWizard(idWizDur60), wizardStep == 2)
	show(findWizard(idWizDur4h), wizardStep == 2)
	show(findWizard(idWizDurCustom), wizardStep == 2)
	show(wizardCustom, wizardStep == 2)
	show(findWizard(idWizSerial), wizardStep == 2)
	show(findWizard(idWizModel), wizardStep == 2)
	show(wizardReason, wizardStep == 3)
	show(wizardBody, wizardStep == 3 || wizardStep == 4)
	show(findWizard(idWizUnlock), wizardStep >= 2)
	show(findWizard(idWizChange), wizardStep > 1)
	setText(wizardDevice, wizardDeviceText())
	if wizardStep == 3 {
		setText(wizardBody, "Explain why this USB device is needed. An administrator reviews the request.")
	}
	if wizardStep == 4 {
		access := "Read & Write"
		if wizardAccess == "read" {
			access = "Read-Only"
		}
		if wizardAccess == "bypass" {
			access = "Device Class Bypass"
		}
		scope := "This serial only"
		if wizardScope == "model" {
			scope = "VID:PID model"
		}
		setText(wizardBody, fmt.Sprintf("%s\nAccess: %s\nDuration: %d minutes\nScope: %s\nReason: %s", wizardDeviceText(), access, wizardMinutes, scope, strings.TrimSpace(getText(wizardReason))))
	}
	if wizardStep == 4 {
		setText(findWizard(idWizNext), "Submit")
	} else {
		setText(findWizard(idWizNext), "Continue")
	}
	call(user32, "InvalidateRect", wizardHwnd, 0, 1)
}

func submitWizard() {
	reason := strings.TrimSpace(getText(wizardReason))
	if reason == "" {
		setText(wizardBody, "Add a short reason so an administrator knows why this USB device is needed.")
		wizardStep = 3
		showWizardStep()
		return
	}
	serial := selectedDevice.Serial
	if wizardScope == "model" {
		serial = ""
	}
	access := "write"
	if wizardAccess == "read" {
		access = "read"
	}
	if wizardAccess == "bypass" {
		reason = reason + " · device class bypass"
	}
	_, err := ipc.Call("", ipc.Request{
		Op: "request", Reason: reason, Minutes: wizardMinutes, Access: access, Scope: wizardScope,
		VendorID: selectedDevice.VendorID, ProductID: selectedDevice.ProductID,
		Serial: serial, ClassName: emptyDashClass(selectedDevice.Class), Name: selectedDevice.Name,
	})
	if err != nil {
		setText(wizardBody, "Could not submit the access request: "+err.Error())
		return
	}
	setText(requestStatus, "Access request submitted.")
	call(user32, "DestroyWindow", wizardHwnd)
	wizardHwnd = 0
	refreshMain()
}

func wizardWndProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmDrawItem:
		drawOwner((*drawItem)(unsafe.Pointer(lp)))
		return 1
	case wmEraseBkgnd:
		var rc rect
		call(user32, "GetClientRect", h, uintptr(unsafe.Pointer(&rc)))
		call(user32, "FillRect", wp, uintptr(unsafe.Pointer(&rc)), bgBrush)
		return 1
	case wmCtlColorStatic, wmCtlColorBtn:
		call(gdi32, "SetTextColor", wp, rgb(243, 244, 246))
		call(gdi32, "SetBkMode", wp, 1)
		return bgBrush
	case wmCtlColorEdit, wmCtlColorListbox:
		call(gdi32, "SetTextColor", wp, rgb(243, 244, 246))
		call(gdi32, "SetBkColor", wp, rgb(22, 25, 32))
		return editBrush
	case wmCommand:
		id := wp & 0xffff
		notify := (wp >> 16) & 0xffff
		switch id {
		case idWizChange:
			wizardStep = 1
			showWizardStep()
		case idWizRead:
			wizardAccess = "read"
		case idWizWrite:
			wizardAccess = "write"
		case idWizBypass:
			wizardAccess = "bypass"
		case idWizDur15:
			wizardMinutes = 15
		case idWizDur30:
			wizardMinutes = 30
		case idWizDur60:
			wizardMinutes = 60
		case idWizDur4h:
			wizardMinutes = 240
		case idWizDurCustom:
			if n, err := strconv.Atoi(strings.TrimSpace(getText(wizardCustom))); err == nil && n > 0 {
				wizardMinutes = n
			}
		case idWizSerial:
			wizardScope = "serial"
		case idWizModel:
			wizardScope = "model"
		case idWizUnlock:
			call(user32, "DestroyWindow", wizardHwnd)
			wizardHwnd = 0
			focusUnlock()
		case idWizBack:
			if wizardStep > 1 {
				wizardStep--
				showWizardStep()
			}
		case idWizNext:
			if wizardStep == 1 {
				index := int(int32(call(user32, "SendMessageW", wizardList, 0x0188, 0, 0)))
				if index >= 0 && index < len(wizardDevices) {
					selectedDevice = wizardDevices[index]
				}
				if selectedDevice.VendorID == "" && selectedDevice.Name == "" {
					setText(wizardDevice, "Select a USB device to continue.")
					return 0
				}
			}
			if wizardStep == 2 && wizardMinutes <= 0 {
				if n, err := strconv.Atoi(strings.TrimSpace(getText(wizardCustom))); err == nil {
					wizardMinutes = n
				}
			}
			if wizardStep < 4 {
				wizardStep++
				showWizardStep()
			} else {
				submitWizard()
			}
		case idWizDevices:
			if notify == 1 {
				index := int(int32(call(user32, "SendMessageW", wizardList, 0x0188, 0, 0)))
				if index >= 0 && index < len(wizardDevices) {
					selectedDevice = wizardDevices[index]
					setText(wizardDevice, wizardDeviceText())
				}
			}
		}
		return 0
	case wmClose:
		call(user32, "DestroyWindow", h)
		return 0
	case wmDestroy:
		wizardHwnd = 0
		return 0
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}
