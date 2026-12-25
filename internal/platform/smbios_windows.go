//go:build windows

package platform

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func smbiosUUID() string {
	mod := windows.NewLazySystemDLL("kernel32.dll")
	proc := mod.NewProc("GetSystemFirmwareTable")
	if err := proc.Find(); err != nil {
		return ""
	}
	const rsmb = 0x52534D42 // 'RSMB'
	size, _, _ := proc.Call(rsmb, 0, 0, 0)
	if size == 0 || size > 1<<20 {
		return ""
	}
	buf := make([]byte, size)
	got, _, _ := proc.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), size)
	if got == 0 || int(got) > len(buf) {
		return ""
	}
	table := buf[:got]
	if len(table) > 8 {
		// Raw SMBIOS firmware table starts with an 8-byte header.
		table = table[8:]
	}
	return ParseSMBIOSUUID(table)
}
