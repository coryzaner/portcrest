//go:build windows

package platform

import (
	"golang.org/x/sys/windows/registry"
)

func machineIDParts() []string {
	guid := ""
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err == nil {
		guid, _, _ = key.GetStringValue("MachineGuid")
		key.Close()
	}
	return []string{guid, smbiosUUID()}
}
