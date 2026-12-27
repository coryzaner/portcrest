//go:build windows

package main

import (
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

const (
	sOK          = 0
	eNoInterface = 0x80004002
	ePointer     = 0x80004003
)

var (
	iidIUnknown                         = windows.GUID{Data1: 0x00000000, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidProcessFailedEventHandler        = windows.GUID{Data1: 0x79E0AEA4, Data2: 0x990B, Data3: 0x42D9, Data4: [8]byte{0xAA, 0x1D, 0x0F, 0xCC, 0x2E, 0x5B, 0xC7, 0xF1}}
	processFailedOnce                   sync.Once
	processFailedHandlerKeepAlive       *processFailedHandler
	processFailedQueryInterfaceCallback = syscall.NewCallback(processFailedQueryInterface)
	processFailedAddRefCallback         = syscall.NewCallback(processFailedAddRef)
	processFailedReleaseCallback        = syscall.NewCallback(processFailedRelease)
	processFailedInvokeCallback         = syscall.NewCallback(processFailedInvoke)
)

type navigationCompletedArgs struct {
	vtbl *navigationCompletedVtbl
}

type navigationCompletedVtbl struct {
	QueryInterface    uintptr
	AddRef            uintptr
	Release           uintptr
	GetIsSuccess      uintptr
	GetWebErrorStatus uintptr
	GetNavigationID   uintptr
}

type coreWebView struct {
	vtbl *coreWebViewVtbl
}

type coreWebViewVtbl struct {
	QueryInterface                 uintptr
	AddRef                         uintptr
	Release                        uintptr
	GetSettings                    uintptr
	GetSource                      uintptr
	Navigate                       uintptr
	NavigateToString               uintptr
	AddNavigationStarting          uintptr
	RemoveNavigationStarting       uintptr
	AddContentLoading              uintptr
	RemoveContentLoading           uintptr
	AddSourceChanged               uintptr
	RemoveSourceChanged            uintptr
	AddHistoryChanged              uintptr
	RemoveHistoryChanged           uintptr
	AddNavigationCompleted         uintptr
	RemoveNavigationCompleted      uintptr
	AddFrameNavigationStarting     uintptr
	RemoveFrameNavigationStarting  uintptr
	AddFrameNavigationCompleted    uintptr
	RemoveFrameNavigationCompleted uintptr
	AddScriptDialogOpening         uintptr
	RemoveScriptDialogOpening      uintptr
	AddPermissionRequested         uintptr
	RemovePermissionRequested      uintptr
	AddProcessFailed               uintptr
	RemoveProcessFailed            uintptr
}

type processFailedHandler struct {
	vtbl *processFailedHandlerVtbl
	refs uintptr
}

type processFailedHandlerVtbl struct {
	QueryInterface uintptr
	AddRef         uintptr
	Release        uintptr
	Invoke         uintptr
}

type processFailedArgs struct {
	vtbl *processFailedArgsVtbl
}

type processFailedArgsVtbl struct {
	QueryInterface       uintptr
	AddRef               uintptr
	Release              uintptr
	GetProcessFailedKind uintptr
}

type eventRegistrationToken struct {
	Value int64
}

func navigationOutcome(args *edge.ICoreWebView2NavigationCompletedEventArgs) (bool, uint32) {
	if args == nil {
		return false, 0
	}
	raw := (*navigationCompletedArgs)(unsafe.Pointer(args))
	if raw.vtbl == nil {
		return false, 0
	}
	var success int32
	_, _, _ = syscall.SyscallN(raw.vtbl.GetIsSuccess, uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(&success)))
	var status uint32
	_, _, _ = syscall.SyscallN(raw.vtbl.GetWebErrorStatus, uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(&status)))
	return success != 0, status
}

func watchWebViewProcessFailed(sender *edge.ICoreWebView2) {
	if sender == nil {
		return
	}
	processFailedOnce.Do(func() {
		handler := &processFailedHandler{refs: 1}
		handler.vtbl = &processFailedHandlerVtbl{
			QueryInterface: processFailedQueryInterfaceCallback,
			AddRef:         processFailedAddRefCallback,
			Release:        processFailedReleaseCallback,
			Invoke:         processFailedInvokeCallback,
		}
		processFailedHandlerKeepAlive = handler
		view := (*coreWebView)(unsafe.Pointer(sender))
		if view.vtbl == nil || view.vtbl.AddProcessFailed == 0 {
			logTray("WebView2 ProcessFailed handler could not be registered")
			return
		}
		var token eventRegistrationToken
		hr, _, _ := syscall.SyscallN(view.vtbl.AddProcessFailed, uintptr(unsafe.Pointer(sender)), uintptr(unsafe.Pointer(handler)), uintptr(unsafe.Pointer(&token)))
		if hr != 0 {
			logTray("WebView2 ProcessFailed registration failed: 0x%x", hr)
			return
		}
		logTray("WebView2 ProcessFailed handler registered")
	})
}

func processFailedQueryInterface(this *processFailedHandler, refiid uintptr, object uintptr) uintptr {
	if object == 0 {
		return ePointer
	}
	*(*uintptr)(unsafe.Pointer(object)) = 0
	if refiid == 0 {
		return eNoInterface
	}
	iid := *(*windows.GUID)(unsafe.Pointer(refiid))
	if iid != iidIUnknown && iid != iidProcessFailedEventHandler {
		return eNoInterface
	}
	*(*uintptr)(unsafe.Pointer(object)) = uintptr(unsafe.Pointer(this))
	processFailedAddRef(this)
	return sOK
}

func processFailedAddRef(this *processFailedHandler) uintptr {
	this.refs++
	return this.refs
}

func processFailedRelease(this *processFailedHandler) uintptr {
	if this.refs > 0 {
		this.refs--
	}
	return this.refs
}

func processFailedInvoke(this *processFailedHandler, sender uintptr, args uintptr) uintptr {
	kind := uint32(0)
	if args != 0 {
		raw := (*processFailedArgs)(unsafe.Pointer(args))
		if raw.vtbl != nil && raw.vtbl.GetProcessFailedKind != 0 {
			_, _, _ = syscall.SyscallN(raw.vtbl.GetProcessFailedKind, args, uintptr(unsafe.Pointer(&kind)))
		}
	}
	logTray("WebView2 ProcessFailed kind=%d", kind)
	_ = this
	_ = sender
	return sOK
}
