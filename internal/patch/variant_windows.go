//go:build windows

package patch

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func decodeBSTR(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	n, _, _ := procSysLen.Call(ptr)
	if n == 0 {
		return ""
	}
	buf := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), n)
	return windows.UTF16ToString(buf)
}
