package tray

import (
	"strings"

	"usbcontrol.dev/agent/internal/ipc"
)

func IsMassStorage(device ipc.TrayDevice) bool {
	cls := strings.ToLower(strings.TrimSpace(device.Class))
	name := strings.ToLower(strings.TrimSpace(device.Name))
	if cls == "storage" || cls == "volume" || cls == "mass_storage" || cls == "08" {
		return true
	}
	return strings.Contains(name, "thumb") || strings.Contains(name, "flash") || strings.Contains(name, "storage")
}

func DeviceTypeLabel(device ipc.TrayDevice) string {
	if IsMassStorage(device) {
		return "USB storage"
	}
	switch strings.ToLower(strings.TrimSpace(device.Class)) {
	case "bluetooth":
		return "Bluetooth"
	case "keyboard", "hid", "mouse":
		return "Keyboard / pointer"
	case "mtp", "ptp":
		return "Phone / camera"
	case "printer":
		return "Printer"
	case "camera", "video":
		return "Camera"
	case "audio":
		return "Audio"
	case "":
		return "USB device"
	default:
		return device.Class
	}
}

func SortTrayDevices(devices []ipc.TrayDevice) []ipc.TrayDevice {
	out := append([]ipc.TrayDevice{}, devices...)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if deviceRank(out[j]) < deviceRank(out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func DefaultTrayDeviceIndex(devices []ipc.TrayDevice, preferredSerial string) int {
	sorted := SortTrayDevices(devices)
	if preferredSerial != "" {
		for i, device := range sorted {
			if device.Serial == preferredSerial && IsMassStorage(device) {
				return i
			}
		}
	}
	for i, device := range sorted {
		if IsMassStorage(device) {
			return i
		}
	}
	if len(sorted) == 0 {
		return -1
	}
	return 0
}

func deviceRank(device ipc.TrayDevice) int {
	if IsMassStorage(device) {
		return 0
	}
	return 1
}
