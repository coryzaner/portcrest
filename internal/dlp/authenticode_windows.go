//go:build windows

package dlp

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func authenticodeFinding(path string) (Finding, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".exe" && ext != ".dll" && ext != ".sys" && ext != ".ps1" {
		return Finding{}, false
	}
	if !signedWindows(path) {
		return Finding{Detector: "authenticode", Rule: "unsigned-or-invalid", Path: path, Masked: "unsigned", Count: 1, Action: "block"}, true
	}
	return Finding{}, false
}

func signedWindows(path string) bool {
	wintrust := windows.NewLazySystemDLL("wintrust.dll")
	proc := wintrust.NewProc("WinVerifyTrust")
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	type winTrustFileInfo struct {
		cbStruct       uint32
		pcwszFilePath  *uint16
		hFile          windows.Handle
		pgKnownSubject *windows.GUID
	}
	type winTrustData struct {
		cbStruct            uint32
		pPolicyCallbackData uintptr
		pSIPClientData      uintptr
		dwUIChoice          uint32
		fdwRevocationChecks uint32
		dwUnionChoice       uint32
		pFile               uintptr
		dwStateAction       uint32
		hWVTStateData       windows.Handle
		pwszURLReference    *uint16
		dwProvFlags         uint32
		dwUIContext         uint32
		pSignatureSettings  uintptr
	}
	info := winTrustFileInfo{cbStruct: uint32(unsafe.Sizeof(winTrustFileInfo{})), pcwszFilePath: file}
	data := winTrustData{cbStruct: uint32(unsafe.Sizeof(winTrustData{})), dwUIChoice: 2, fdwRevocationChecks: 0, dwUnionChoice: 1, pFile: uintptr(unsafe.Pointer(&info)), dwStateAction: 0, dwProvFlags: 0x00000010}
	action := windows.GUID{Data1: 0x00AAC56B, Data2: 0xCD44, Data3: 0x11d0, Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&data)))
	return r == 0
}

var _ = syscall.Errno(0)
