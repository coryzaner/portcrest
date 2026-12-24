package platform

import (
	"strings"
)

// ClassifyInterface decides one USB interface. Storage, phones, ADB, and USB network are named so policy can block them without treating a composite device as one class.
func ClassifyInterface(class, subclass, protocol string, report []byte, hasBlock bool) (string, bool) {
	class = strings.ToLower(strings.TrimSpace(class))
	subclass = strings.ToLower(strings.TrimSpace(subclass))
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	switch class {
	case "09":
		return "hub", true
	case "08":
		return "storage", false
	case "03":
		return classifyHID(protocol, report), false
	case "06":
		if subclass == "01" && protocol == "01" {
			return "ptp", false
		}
		return "mtp", false
	case "0e":
		return "camera", false
	case "07":
		return "printer", false
	case "0b":
		return "smartcard", false
	case "01":
		return "audio", false
	case "0a":
		return "usbnetwork", false
	case "02":
		if subclass == "06" || subclass == "0d" || protocol == "ff" {
			return "usbnetwork", false
		}
		return "serial", false
	case "e0":
		if subclass == "01" && protocol == "01" {
			return "bluetooth", false
		}
		return "usbnetwork", false
	case "ff":
		if subclass == "42" || subclass == "42\n" {
			return "adb", false
		}
		if hasBlock {
			return "storage", false
		}
		return "vendor", false
	default:
		if hasBlock {
			return "volume", false
		}
		return "other", false
	}
}

func classifyHID(protocol string, report []byte) string {
	if hidUsage(report, 0xF1D0) {
		return "fido"
	}
	if protocol == "01" || (protocol == "00" && hidUsage(report, 0x07)) || (protocol == "" && hidUsage(report, 0x07)) {
		return "keyboard"
	}
	if protocol == "02" {
		return "mouse"
	}
	return "hid"
}

func hidUsage(report []byte, page uint16) bool {
	for i := 0; i < len(report); i++ {
		prefix := report[i]
		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+size >= len(report) {
			break
		}
		typ := (prefix >> 2) & 0x03
		tag := prefix >> 4
		if typ == 1 && tag == 0 && size > 0 {
			var value uint16
			for n := 0; n < size && n < 2; n++ {
				value |= uint16(report[i+1+n]) << (8 * n)
			}
			if value == page {
				return true
			}
		}
		i += size
	}
	return false
}

// ClassifyWindows reads the setup class, hardware id, and compatible ids. PCI and NVMe are not USB.
func ClassifyWindows(className, hardware, compatible, instance string) (string, bool, string) {
	text := strings.ToLower(hardware + " " + compatible + " " + instance + " " + className)
	bus := "usb"
	if strings.Contains(text, "nvme") || strings.Contains(text, "thunderbolt") || strings.Contains(text, `pci\`) {
		bus = "other"
	}
	if strings.Contains(text, "root_hub") || strings.EqualFold(className, "USBHub") || strings.Contains(text, `usb\class_09`) {
		return "hub", true, bus
	}
	if strings.Contains(text, "usbstor\\floppy") {
		return "storage", false, "usb"
	}
	if strings.Contains(text, "usbstor") || strings.Contains(text, `usb\class_08`) || strings.Contains(text, "disk&ven_") {
		return "storage", false, "usb"
	}
	if strings.Contains(text, `usb\class_ff&subclass_42`) || strings.Contains(text, "adb") {
		return "adb", false, "usb"
	}
	if strings.Contains(text, "rndis") || strings.Contains(text, `usb\class_0a`) || strings.Contains(text, "ncm") || strings.Contains(text, `usb\class_02&subclass_06`) || strings.Contains(text, `usb\class_02&subclass_0d`) || strings.Contains(text, `usb\class_e0&subclass_01&prot_03`) {
		return "usbnetwork", false, "usb"
	}
	if strings.EqualFold(className, "Keyboard") || strings.Contains(text, `usb\class_03&subclass_01&prot_01`) || strings.Contains(text, `usb\class_03&subclass_00&prot_01`) {
		return "keyboard", false, "usb"
	}
	if strings.EqualFold(className, "Mouse") || strings.Contains(text, `usb\class_03&subclass_01&prot_02`) || strings.Contains(text, `prot_02`) && strings.Contains(text, `usb\class_03`) {
		return "mouse", false, "usb"
	}
	if strings.Contains(text, "fido") || strings.Contains(text, "yubikey") {
		return "fido", false, "usb"
	}
	if strings.EqualFold(className, "SmartCard") || strings.Contains(text, `usb\class_0b`) {
		return "smartcard", false, "usb"
	}
	if strings.EqualFold(className, "Media") || strings.EqualFold(className, "AudioEndpoint") || strings.Contains(text, `usb\class_01`) {
		return "audio", false, "usb"
	}
	if strings.Contains(text, `usb\class_06&subclass_01&prot_01`) || strings.Contains(text, "ptp") {
		return "ptp", false, "usb"
	}
	if strings.EqualFold(className, "WPD") || strings.Contains(text, `usb\class_06`) {
		return "mtp", false, "usb"
	}
	if strings.EqualFold(className, "Camera") || (strings.EqualFold(className, "Image") && !strings.Contains(text, `usb\class_06`)) || strings.Contains(text, `usb\class_0e`) {
		return "camera", false, "usb"
	}
	if strings.EqualFold(className, "Printer") || strings.Contains(text, `usb\class_07`) {
		return "printer", false, "usb"
	}
	if strings.Contains(text, `usb\class_ff`) {
		if strings.Contains(text, "disk") {
			return "storage", false, "usb"
		}
		return "vendor", false, "usb"
	}
	if strings.Contains(text, `usb\class_02`) {
		return "serial", false, "usb"
	}
	if strings.EqualFold(className, "DiskDrive") || strings.EqualFold(className, "CDROM") {
		if bus == "other" {
			return "volume", false, bus
		}
		return "volume", false, "usb"
	}
	if strings.EqualFold(className, "USB") && strings.Contains(text, "class_03") {
		return "hid", false, "usb"
	}
	return "other", false, bus
}

func SerialFromInstance(instance string) string {
	parts := strings.Split(strings.TrimSpace(instance), `\`)
	if len(parts) < 2 {
		return ""
	}
	serial := strings.TrimSpace(parts[len(parts)-1])
	if serial == "" || strings.Contains(strings.ToLower(serial), "vid_") || strings.Contains(strings.ToLower(serial), "&") {
		return ""
	}
	if len(serial) > 64 {
		return ""
	}
	return serial
}
