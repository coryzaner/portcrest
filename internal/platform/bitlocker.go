package platform

import "strings"

// ParseBitLockerStatus reads manage-bde or Get-BitLockerVolume text.
// On means the volume is encrypted. Off means it is not. Anything else is unknown.
func ParseBitLockerStatus(output string) *bool {
	text := strings.ToLower(output)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if strings.Contains(text, "protection status") && strings.Contains(text, "off") && !strings.Contains(text, "protection on") {
		value := false
		return &value
	}
	if strings.Contains(text, "fully decrypted") || strings.Contains(text, "protection off") {
		value := false
		return &value
	}
	if strings.Contains(text, "fully encrypted") || strings.Contains(text, "protection on") || strings.Contains(text, "protection status: on") {
		value := true
		return &value
	}
	return nil
}

// AnnotateBitLocker sets Encrypted from a per-mount lookup. A nil lookup result stays unknown.
func AnnotateBitLocker(devices []Observed, lookup func(mount string) *bool) {
	if lookup == nil {
		return
	}
	for i := range devices {
		if devices[i].Class != "storage" && devices[i].Class != "volume" {
			continue
		}
		if strings.TrimSpace(devices[i].Mount) == "" {
			continue
		}
		devices[i].Encrypted = lookup(devices[i].Mount)
	}
}
