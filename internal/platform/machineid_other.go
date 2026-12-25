//go:build !windows

package platform

func machineIDParts() []string {
	return []string{readTrimmed("/etc/machine-id"), readTrimmed("/sys/class/dmi/id/product_uuid")}
}

func smbiosUUID() string { return "" }
