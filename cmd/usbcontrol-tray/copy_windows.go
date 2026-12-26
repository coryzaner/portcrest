//go:build windows

package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

func copyText(value string) error {
	user32dll := windows.NewLazySystemDLL("user32.dll")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	open := user32dll.NewProc("OpenClipboard")
	closeClip := user32dll.NewProc("CloseClipboard")
	empty := user32dll.NewProc("EmptyClipboard")
	set := user32dll.NewProc("SetClipboardData")
	alloc := kernel32.NewProc("GlobalAlloc")
	lock := kernel32.NewProc("GlobalLock")
	unlock := kernel32.NewProc("GlobalUnlock")
	utf, err := windows.UTF16FromString(value)
	if err != nil {
		return err
	}
	bytes := len(utf) * 2
	handle, _, _ := alloc.Call(0x0002, uintptr(bytes)) // GMEM_MOVEABLE
	if handle == 0 {
		return fmt.Errorf("clipboard memory is unavailable")
	}
	ptr, _, _ := lock.Call(handle)
	if ptr == 0 {
		return fmt.Errorf("clipboard memory could not be locked")
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(utf))
	copy(dst, utf)
	_, _, _ = unlock.Call(handle)
	opened, _, _ := open.Call(0)
	if opened == 0 {
		return fmt.Errorf("the clipboard is busy")
	}
	defer closeClip.Call()
	_, _, _ = empty.Call()
	if setHandle, _, _ := set.Call(13, handle); setHandle == 0 { // CF_UNICODETEXT
		return fmt.Errorf("the endpoint ID could not be copied")
	}
	return nil
}
