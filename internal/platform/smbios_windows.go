//go:build windows

package platform

func smbiosUUID() string {
	return readTrimmed(`C:\Windows\System32\restore\MachineGuid.txt`)
}
