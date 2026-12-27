//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
)

const (
	wsOverlappedWindow  = 0x00CF0000
	swHide              = 0
	swShow              = 5
	swRestore           = 9
	wmPaint             = 0x000F
	wmSize              = 0x0005
	wmShowWindow        = 0x0018
	wmWindowPosChanged  = 0x0047
	webviewHTMLMaxBytes = 2 << 20
	portcrestWindowBG   = 0x00140e0b // COLORREF for #0b0e14
)

var (
	mainHwnd    uintptr
	mainProcRef = syscall.NewCallback(mainWndProc)
	chromium    *edge.Chromium
	webviewOK   bool
	pendingPage string
	uiReady     bool
	navFailed   bool
)

func createMainWindow(instance uintptr) {
	className := w("PortCrestWebView")
	wc := wndClass{
		instance:   instance,
		wndProc:    mainProcRef,
		cursor:     call(user32, "LoadCursorW", 0, 32512),
		icon:       icon,
		smallIcon:  iconSmall,
		background: call(gdi32, "CreateSolidBrush", portcrestWindowBG),
		class:      className,
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	call(user32, "RegisterClassExW", uintptr(unsafe.Pointer(&wc)))
	mainHwnd = call(user32, "CreateWindowExW", 0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(w("PortCrest"))), wsOverlappedWindow, 80, 60, 1180, 760, 0, 0, instance, 0)
	if mainHwnd == 0 {
		logTray("main window could not be created")
		return
	}
	if err := startWebView(); err != nil {
		webviewOK = false
		logTray("WebView2 unavailable, using fallback window: %s", err.Error())
		call(user32, "SetWindowTextW", mainHwnd, uintptr(unsafe.Pointer(w("PortCrest"))))
	} else {
		webviewOK = true
		logTray("WebView2 window ready")
	}
	uiReady = true
}

func startWebView() error {
	chromium = edge.NewChromium()
	chromium.DataPath = webviewDataPath()
	chromium.MessageCallback = onWebMessage
	chromium.NavigationCompletedCallback = func(sender *edge.ICoreWebView2, args *edge.ICoreWebView2NavigationCompletedEventArgs) {
		success, status := navigationOutcome(args)
		logTray("WebView2 NavigationCompleted success=%v WebErrorStatus=%d htmlBytes=%d", success, status, len(trayHTML))
		watchWebViewProcessFailed(sender)
		if !success {
			navFailed = true
			logTray("WebView2 navigation failed; the endpoint window may stay blank until the next show")
			return
		}
		navFailed = false
		pushSnapshot()
		if pendingPage != "" {
			evalJS("window.portcrestShow(" + jsonString(pendingPage) + ")")
			pendingPage = ""
		}
	}
	if !chromium.Embed(mainHwnd) {
		return errString("Microsoft Edge WebView2 Runtime is not installed")
	}
	if settings, err := chromium.GetSettings(); err == nil {
		_ = settings.PutAreDevToolsEnabled(false)
		_ = settings.PutAreDefaultContextMenusEnabled(false)
		_ = settings.PutIsStatusBarEnabled(false)
		_ = settings.PutAreHostObjectsAllowed(false)
		_ = settings.PutIsZoomControlEnabled(false)
		_ = settings.PutAreBrowserAcceleratorKeysEnabled(false)
	} else {
		logTray("WebView2 settings unavailable: %s", err.Error())
	}
	applyWebViewChrome()
	chromium.Init(`document.addEventListener("click",function(e){var a=e.target.closest("a"); if(a){e.preventDefault();}});`)
	if len(trayHTML) == 0 || len(trayHTML) >= webviewHTMLMaxBytes {
		return errString("tray HTML is empty or exceeds the WebView2 NavigateToString size limit")
	}
	logTray("WebView2 NavigateToString htmlBytes=%d", len(trayHTML))
	chromium.NavigateToString(trayHTML)
	presentWebView()
	return nil
}

func applyWebViewChrome() {
	if chromium == nil {
		return
	}
	controller := chromium.GetController()
	if controller == nil {
		return
	}
	if controller2 := controller.GetICoreWebView2Controller2(); controller2 != nil {
		_ = controller2.PutDefaultBackgroundColor(edge.COREWEBVIEW2_COLOR{A: 255, R: 0x0b, G: 0x0e, B: 0x14})
	}
}

func presentWebView() {
	if chromium == nil || chromium.GetController() == nil {
		return
	}
	if err := chromium.Show(); err != nil {
		logTray("WebView2 Show failed: %s", err.Error())
	}
	chromium.Resize()
	if err := chromium.NotifyParentWindowPositionChanged(); err != nil {
		logTray("WebView2 NotifyParentWindowPositionChanged failed: %s", err.Error())
	}
}

func webviewDataPath() string {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, "PortCrest", "WebView2")
	}
	return filepath.Join(os.TempDir(), "PortCrest", "WebView2")
}

func mainWndProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmSize:
		presentWebView()
		return 0
	case wmShowWindow:
		if wp != 0 {
			presentWebView()
			if navFailed {
				chromium.NavigateToString(trayHTML)
			}
			refreshMain()
		}
		return 0
	case wmWindowPosChanged:
		presentWebView()
		return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
	case wmRefresh:
		refreshMain()
		return 0
	case wmClose:
		call(user32, "ShowWindow", h, swHide)
		return 0
	case wmDestroy:
		return 0
	case wmPaint:
		if !webviewOK {
			paintFallback(h)
			return 0
		}
	}
	return call(user32, "DefWindowProcW", h, uintptr(msg), wp, lp)
}

func paintFallback(h uintptr) {
	var paint [72]byte
	hdc := call(user32, "BeginPaint", h, uintptr(unsafe.Pointer(&paint[0])))
	if hdc == 0 {
		return
	}
	var client rect
	call(user32, "GetClientRect", h, uintptr(unsafe.Pointer(&client)))
	client.left += 24
	client.top += 24
	client.right -= 24
	msg := w("PortCrest needs the Microsoft Edge WebView2 Runtime to show the endpoint window. The tray icon and menu still work.")
	call(user32, "DrawTextW", hdc, uintptr(unsafe.Pointer(msg)), uintptr(^uint32(0)), uintptr(unsafe.Pointer(&client)), 0x00000010)
	call(user32, "EndPaint", h, uintptr(unsafe.Pointer(&paint[0])))
}

type rect struct{ left, top, right, bottom int32 }

func showMainWindow() {
	if mainHwnd == 0 {
		return
	}
	call(user32, "ShowWindow", mainHwnd, swRestore)
	call(user32, "ShowWindow", mainHwnd, swShow)
	call(user32, "SetForegroundWindow", mainHwnd)
	presentWebView()
	if navFailed && chromium != nil {
		chromium.NavigateToString(trayHTML)
	}
	refreshMain()
}

func focusRequest() {
	pendingPage = "overview"
	showMainWindow()
	evalJS(`window.portcrestShow("overview")`)
}

func focusUnlock() {
	pendingPage = "unlock"
	showMainWindow()
	evalJS(`window.portcrestShow("unlock")`)
}

func setBanner(text string) {
	evalJS("window.portcrestUpdate(" + jsonString(map[string]any{"detail": text}) + ")")
}

func refreshMain() {
	if !uiReady || mainHwnd == 0 {
		return
	}
	if !webviewOK {
		call(user32, "InvalidateRect", mainHwnd, 0, 1)
		return
	}
	pushSnapshot()
}

func pushSnapshot() {
	snap := currentTraySnapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	evalJS("window.portcrestUpdate(" + string(raw) + ")")
}

func onWebMessage(msg string) {
	var envelope struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(msg), &envelope)
	resp := handleTrayRPC(msg)
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	if envelope.ID != "" {
		evalJS("window.portcrestReply(" + jsonString(envelope.ID) + "," + string(raw) + ")")
	}
	if resp.OpRefresh() {
		pushSnapshot()
	}
}

func (r trayRPCResponse) OpRefresh() bool {
	return r.Detail != "" || r.RequestID != "" || r.ExpiresAt != ""
}

func evalJS(script string) {
	if chromium != nil && webviewOK {
		chromium.Eval(script)
	}
}

func jsonString(value any) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

type errString string

func (e errString) Error() string { return string(e) }
