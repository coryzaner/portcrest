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
	idWizBack      = 3101
	idWizNext      = 3102
	idWizChange    = 3103
	idWizRead      = 3110
	idWizWrite     = 3111
	idWizBypass    = 3112
	idWizDur15     = 3120
	idWizDur30     = 3121
	idWizDur60     = 3122
	idWizDur4h     = 3123
	idWizDurCustom = 3124
	idWizSerial    = 3130
	idWizModel     = 3131
	idWizReason    = 3140
	idWizCustom    = 3141
	idWizUnlock    = 3142
	idWizDevices   = 3150
)

var (
	wizardHwnd                             uintptr
	wizardProcRef                          = syscall.NewCallback(wizardWndProc)
	wizardStep                             = 1
	wizardAccess                           = "write"
	wizardScope                            = "serial"
	wizardMinutes                          = 60
	wizardDevices                          []ipc.TrayEvent
	wizardList, wizardReason, wizardCustom uintptr
	wizardTitle, wizardBody, wizardDevice  uintptr
	wizardAccessLabel, wizardDurationLabel uintptr
	wizardReasonLabel, wizardCustomLabel   uintptr
	wizardClassReady                       bool
)

func openRequestWizard() {
	if wizardHwnd != 0 {
		centerWizard()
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
	x, y := wizardOrigin(width, height)
	wizardHwnd = call(user32, "CreateWindowExW", 0, ptr(w("PortCrestRequestWizard")), ptr(w("Request USB Exception")), wsOverlappedWindow|wsClipChildren, uintptr(x), uintptr(y), uintptr(width), uintptr(height), mainHwnd, 0, instance, 0)
	if wizardHwnd == 0 {
		return
	}
	resetWizardState()
	if selectedDevice.VendorID != "" || selectedDevice.Name != "" {
		wizardStep = 2
	}
	wizardTitle = ctl(wizardHwnd, "STATIC", wizardStepTitle(), 0, tray.Scale(24, currentDPI), tray.Scale(18, currentDPI), tray.Scale(660, currentDPI), tray.Scale(22, currentDPI), 0)
	wizardDevice = ctl(wizardHwnd, "STATIC", wizardDeviceText(), 0, tray.Scale(24, currentDPI), tray.Scale(52, currentDPI), tray.Scale(520, currentDPI), tray.Scale(48, currentDPI), 0)
	navButton(wizardHwnd, "Change", idWizChange)
	wizardList = ctl(wizardHwnd, "LISTBOX", "", wsBorder|wsVScroll|0x0001|wsTabstop, tray.Scale(24, currentDPI), tray.Scale(110, currentDPI), tray.Scale(660, currentDPI), tray.Scale(300, currentDPI), idWizDevices)
	fillWizardDevices()
	wizardAccessLabel = ctl(wizardHwnd, "STATIC", "Access", 0, tray.Scale(24, currentDPI), tray.Scale(96, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI), 0)
	navButton(wizardHwnd, "Read-Only", idWizRead)
	navButton(wizardHwnd, "Read & Write", idWizWrite)
	navButton(wizardHwnd, "Device Class Bypass", idWizBypass)
	wizardDurationLabel = ctl(wizardHwnd, "STATIC", "Duration", 0, tray.Scale(24, currentDPI), tray.Scale(184, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI), 0)
	navButton(wizardHwnd, "15m", idWizDur15)
	navButton(wizardHwnd, "30m", idWizDur30)
	navButton(wizardHwnd, "60m", idWizDur60)
	navButton(wizardHwnd, "4h", idWizDur4h)
	navButton(wizardHwnd, "Custom", idWizDurCustom)
	wizardCustomLabel = ctl(wizardHwnd, "STATIC", "Custom (minutes)", 0, tray.Scale(24, currentDPI), tray.Scale(248, currentDPI), tray.Scale(140, currentDPI), tray.Scale(20, currentDPI), 0)
	wizardCustom = edit(wizardHwnd, "90", tray.Scale(168, currentDPI), tray.Scale(244, currentDPI), tray.Scale(80, currentDPI), tray.Scale(28, currentDPI), idWizCustom)
	navButton(wizardHwnd, "This serial only", idWizSerial)
	navButton(wizardHwnd, "VID:PID model", idWizModel)
	wizardReasonLabel = ctl(wizardHwnd, "STATIC", "Reason", 0, tray.Scale(24, currentDPI), tray.Scale(96, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI), 0)
	wizardReason = edit(wizardHwnd, "", tray.Scale(24, currentDPI), tray.Scale(120, currentDPI), tray.Scale(660, currentDPI), tray.Scale(32, currentDPI), idWizReason)
	wizardBody = ctl(wizardHwnd, "STATIC", "", 0, tray.Scale(24, currentDPI), tray.Scale(160, currentDPI), tray.Scale(660, currentDPI), tray.Scale(240, currentDPI), 0)
	navButton(wizardHwnd, "Have an offline unlock code?", idWizUnlock)
	navButton(wizardHwnd, "Back", idWizBack)
	navButton(wizardHwnd, "Continue", idWizNext)
	layoutWizard()
	showWizardStep()
	centerWizard()
	call(user32, "ShowWindow", wizardHwnd, swShow)
}

func resetWizardState() {
	wizardStep = 1
	wizardAccess = "write"
	wizardScope = "serial"
	wizardMinutes = 60
}

func closeRequestWizard() {
	if wizardHwnd != 0 {
		call(user32, "DestroyWindow", wizardHwnd)
	}
	wizardHwnd = 0
	wizardList, wizardReason, wizardCustom = 0, 0, 0
	wizardTitle, wizardBody, wizardDevice = 0, 0, 0
	wizardAccessLabel, wizardDurationLabel, wizardReasonLabel, wizardCustomLabel = 0, 0, 0, 0
	resetWizardState()
}

func wizardOrigin(width, height int) (int, int) {
	var owner rect
	if mainHwnd != 0 {
		call(user32, "GetWindowRect", mainHwnd, uintptr(unsafe.Pointer(&owner)))
	}
	screenW := int(call(user32, "GetSystemMetrics", 0))
	screenH := int(call(user32, "GetSystemMetrics", 1))
	return tray.CenteredOver(int(owner.left), int(owner.top), int(owner.right-owner.left), int(owner.bottom-owner.top), width, height, 0, 0, screenW, screenH)
}

func centerWizard() {
	if wizardHwnd == 0 {
		return
	}
	width, height := tray.Scale(720, currentDPI), tray.Scale(560, currentDPI)
	x, y := wizardOrigin(width, height)
	call(user32, "SetWindowPos", wizardHwnd, 0, uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0x0014)
}

func wizardStepTitle() string {
	steps := []string{"1 Select Device", "2 Access & Duration", "3 Justification", "4 Review & Submit"}
	parts := make([]string, len(steps))
	for i, step := range steps {
		if i+1 == wizardStep {
			parts[i] = "[" + step + "]"
		} else {
			parts[i] = step
		}
	}
	return strings.Join(parts, "  →  ")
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
	call(user32, "SendMessageW", wizardList, 0x0184, 0, 0)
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
	moveOn(wizardHwnd, wizardAccessLabel, tray.Scale(24, currentDPI), tray.Scale(96, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizRead), tray.Scale(24, currentDPI), tray.Scale(120, currentDPI), tray.Scale(200, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizWrite), tray.Scale(236, currentDPI), tray.Scale(120, currentDPI), tray.Scale(200, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizBypass), tray.Scale(448, currentDPI), tray.Scale(120, currentDPI), tray.Scale(220, currentDPI), tray.Scale(56, currentDPI))
	moveOn(wizardHwnd, wizardDurationLabel, tray.Scale(24, currentDPI), tray.Scale(184, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur15), tray.Scale(24, currentDPI), tray.Scale(208, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur30), tray.Scale(112, currentDPI), tray.Scale(208, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur60), tray.Scale(200, currentDPI), tray.Scale(208, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDur4h), tray.Scale(288, currentDPI), tray.Scale(208, currentDPI), tray.Scale(80, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizDurCustom), tray.Scale(376, currentDPI), tray.Scale(208, currentDPI), tray.Scale(90, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, wizardCustomLabel, tray.Scale(24, currentDPI), tray.Scale(252, currentDPI), tray.Scale(140, currentDPI), tray.Scale(20, currentDPI))
	moveOn(wizardHwnd, wizardCustom, tray.Scale(168, currentDPI), tray.Scale(248, currentDPI), tray.Scale(80, currentDPI), tray.Scale(28, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizSerial), tray.Scale(24, currentDPI), tray.Scale(300, currentDPI), tray.Scale(160, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, findWizard(idWizModel), tray.Scale(196, currentDPI), tray.Scale(300, currentDPI), tray.Scale(160, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, wizardReasonLabel, tray.Scale(24, currentDPI), tray.Scale(96, currentDPI), tray.Scale(200, currentDPI), tray.Scale(20, currentDPI))
	moveOn(wizardHwnd, wizardReason, tray.Scale(24, currentDPI), tray.Scale(120, currentDPI), tray.Scale(660, currentDPI), tray.Scale(32, currentDPI))
	moveOn(wizardHwnd, wizardBody, tray.Scale(24, currentDPI), tray.Scale(160, currentDPI), tray.Scale(660, currentDPI), tray.Scale(240, currentDPI))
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
	show(wizardAccessLabel, wizardStep == 2)
	show(findWizard(idWizRead), wizardStep == 2)
	show(findWizard(idWizWrite), wizardStep == 2)
	show(findWizard(idWizBypass), wizardStep == 2)
	show(wizardDurationLabel, wizardStep == 2)
	show(findWizard(idWizDur15), wizardStep == 2)
	show(findWizard(idWizDur30), wizardStep == 2)
	show(findWizard(idWizDur60), wizardStep == 2)
	show(findWizard(idWizDur4h), wizardStep == 2)
	show(findWizard(idWizDurCustom), wizardStep == 2)
	show(wizardCustomLabel, wizardStep == 2)
	show(wizardCustom, wizardStep == 2)
	show(findWizard(idWizSerial), wizardStep == 2)
	show(findWizard(idWizModel), wizardStep == 2)
	show(wizardReasonLabel, wizardStep == 3)
	show(wizardReason, wizardStep == 3)
	show(wizardBody, wizardStep == 3 || wizardStep == 4)
	show(findWizard(idWizUnlock), wizardStep >= 2)
	show(findWizard(idWizChange), wizardStep > 1)
	setText(wizardTitle, wizardStepTitle())
	setText(wizardDevice, wizardDeviceText())
	if wizardStep == 3 {
		setText(wizardBody, "Explain why this USB device is needed. An administrator reviews the request.")
	}
	if wizardStep == 4 {
		scope := "This serial only"
		if wizardScope == "model" {
			scope = "VID:PID model"
		}
		setText(wizardBody, fmt.Sprintf("%s\nAccess: %s\nDuration: %d minutes\nScope: %s\nReason: %s", wizardDeviceText(), tray.AccessLabel(wizardAccess), wizardMinutes, scope, strings.TrimSpace(getText(wizardReason))))
	}
	if wizardStep == 4 {
		setText(findWizard(idWizNext), "Submit")
	} else {
		setText(findWizard(idWizNext), "Continue")
	}
	invalidateWizardButtons()
	call(user32, "InvalidateRect", wizardHwnd, 0, 1)
}

func invalidateWizardButtons() {
	for _, id := range []int{idWizRead, idWizWrite, idWizBypass, idWizDur15, idWizDur30, idWizDur60, idWizDur4h, idWizDurCustom, idWizSerial, idWizModel, idWizBack, idWizNext, idWizChange, idWizUnlock} {
		if hwnd := findWizard(id); hwnd != 0 {
			call(user32, "InvalidateRect", hwnd, 0, 1)
		}
	}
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
	resp, err := ipc.Call("", ipc.Request{
		Op: "request", Reason: reason, Minutes: wizardMinutes, Access: access, Scope: wizardScope,
		VendorID: selectedDevice.VendorID, ProductID: selectedDevice.ProductID,
		Serial: serial, ClassName: emptyDashClass(selectedDevice.Class), Name: selectedDevice.Name,
	})
	if err != nil {
		setText(wizardBody, "Could not submit the access request: "+err.Error())
		return
	}
	setText(requestStatus, tray.RequestSubmittedMessage(resp.RequestID, resp.SubmittedAt))
	closeRequestWizard()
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
			invalidateWizardButtons()
		case idWizWrite:
			wizardAccess = "write"
			invalidateWizardButtons()
		case idWizBypass:
			wizardAccess = "bypass"
			invalidateWizardButtons()
		case idWizDur15:
			wizardMinutes = 15
			invalidateWizardButtons()
		case idWizDur30:
			wizardMinutes = 30
			invalidateWizardButtons()
		case idWizDur60:
			wizardMinutes = 60
			invalidateWizardButtons()
		case idWizDur4h:
			wizardMinutes = 240
			invalidateWizardButtons()
		case idWizDurCustom:
			if n, err := strconv.Atoi(strings.TrimSpace(getText(wizardCustom))); err == nil && n > 0 {
				wizardMinutes = n
			}
			invalidateWizardButtons()
		case idWizSerial:
			wizardScope = "serial"
			invalidateWizardButtons()
		case idWizModel:
			wizardScope = "model"
			invalidateWizardButtons()
		case idWizUnlock:
			closeRequestWizard()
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
			if wizardStep == 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(getText(wizardCustom))); err == nil && n > 0 && wizardMinutes != 15 && wizardMinutes != 30 && wizardMinutes != 60 && wizardMinutes != 240 {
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
		closeRequestWizard()
		return 0
	case wmDestroy:
		wizardHwnd = 0
		return 0
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}
