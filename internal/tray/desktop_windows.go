//go:build windows

package tray

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	coinitApartmentThreaded = 0x2
	rpcEChangedMode         = 0x80010106
	sFalse                  = 1
)

var (
	ole32              = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx = ole32.NewProc("CoInitializeEx")
	procCoUninitialize = ole32.NewProc("CoUninitialize")
	procCoCreate       = ole32.NewProc("CoCreateInstance")
)

var (
	clsidShellLink     = windows.GUID{Data1: 0x00021401, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIShellLinkW     = windows.GUID{Data1: 0x000214F9, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPersistFile    = windows.GUID{Data1: 0x0000010B, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPropertyStore  = windows.GUID{Data1: 0x886D8EEB, Data2: 0x8CF2, Data3: 0x4446, Data4: [8]byte{0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99}}
	pkeyAppUserModelID = propertyKey{Fmtid: windows.GUID{Data1: 0x9F4C2855, Data2: 0x9F79, Data3: 0x4B39, Data4: [8]byte{0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3}}, Pid: 5}
)

type propertyKey struct {
	Fmtid windows.GUID
	Pid   uint32
}

type propVariant struct {
	Vt         uint16
	wReserved1 uint16
	wReserved2 uint16
	wReserved3 uint16
	Val        uintptr
	pad        uintptr
}

func registerDesktopIntegrationFor(trayExePath string) error {
	exe, err := filepath.Abs(strings.TrimSpace(trayExePath))
	if err != nil {
		return err
	}
	if exe == "" || strings.ContainsAny(exe, "\"\n\r") {
		return fmt.Errorf("tray path was rejected")
	}
	if !strings.EqualFold(filepath.Base(exe), "PortCrest-Tray.exe") {
		return fmt.Errorf("desktop integration requires PortCrest-Tray.exe")
	}
	if err := registerProtocol(exe); err != nil {
		return err
	}
	return writeStartMenuShortcut(exe)
}

func toastDeliveryReady() bool {
	if !protocolRegistered() {
		return false
	}
	path, err := startMenuShortcutPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func registerProtocol(exe string) error {
	root, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\portcrest`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.SetStringValue("", "URL:PortCrest Protocol"); err != nil {
		return err
	}
	if err := root.SetStringValue("URL Protocol", ""); err != nil {
		return err
	}
	cmd, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\portcrest\shell\open\command`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer cmd.Close()
	return cmd.SetStringValue("", `"`+exe+`" "%1"`)
}

func protocolRegistered() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\portcrest\shell\open\command`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetStringValue("")
	return err == nil && ProtocolTargetsTray(value)
}

func startMenuShortcutPath() (string, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return "", fmt.Errorf("APPDATA is unavailable")
	}
	dir := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "PortCrest.lnk"), nil
}

func writeStartMenuShortcut(exe string) error {
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		errCh <- writeStartMenuShortcutSTA(exe)
	}()
	return <-errCh
}

func initSTA() (uninit bool, err error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	switch hr {
	case 0:
		return true, nil
	case sFalse:
		return false, nil
	case rpcEChangedMode:
		return false, fmt.Errorf("CoInitializeEx failed: RPC_E_CHANGED_MODE")
	default:
		if hr != 0 {
			return false, fmt.Errorf("CoInitializeEx failed: 0x%x", hr)
		}
		return true, nil
	}
}

func writeStartMenuShortcutSTA(exe string) error {
	path, err := startMenuShortcutPath()
	if err != nil {
		return err
	}
	uninit, err := initSTA()
	if err != nil {
		return err
	}
	if uninit {
		defer procCoUninitialize.Call()
	}
	var link uintptr
	hr, _, _ := procCoCreate.Call(uintptr(unsafe.Pointer(&clsidShellLink)), 0, 0x17, uintptr(unsafe.Pointer(&iidIShellLinkW)), uintptr(unsafe.Pointer(&link)))
	if hr != 0 || link == 0 {
		return fmt.Errorf("ShellLink could not be created")
	}
	defer release(link)
	exe16, _ := windows.UTF16PtrFromString(exe)
	work16, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	desc16, _ := windows.UTF16PtrFromString("PortCrest")
	if syscallN(vtable(link, 20), link, uintptr(unsafe.Pointer(exe16))) != 0 {
		return fmt.Errorf("shortcut path could not be set")
	}
	_ = syscallN(vtable(link, 9), link, uintptr(unsafe.Pointer(work16)))
	_ = syscallN(vtable(link, 7), link, uintptr(unsafe.Pointer(desc16)))
	store, err := queryInterface(link, iidIPropertyStore)
	if err != nil {
		return err
	}
	defer release(store)
	id16, _ := windows.UTF16PtrFromString(AppUserModelID)
	variant := propVariant{Vt: 31, Val: uintptr(unsafe.Pointer(id16))}
	if syscallN(vtable(store, 6), store, uintptr(unsafe.Pointer(&pkeyAppUserModelID)), uintptr(unsafe.Pointer(&variant))) != 0 {
		return fmt.Errorf("shortcut AppUserModelID could not be set")
	}
	if syscallN(vtable(store, 7), store) != 0 {
		return fmt.Errorf("shortcut properties could not be saved")
	}
	persist, err := queryInterface(link, iidIPersistFile)
	if err != nil {
		return err
	}
	defer release(persist)
	path16, _ := windows.UTF16PtrFromString(path)
	if syscallN(vtable(persist, 6), persist, uintptr(unsafe.Pointer(path16)), 1) != 0 {
		return fmt.Errorf("shortcut could not be written")
	}
	return nil
}
