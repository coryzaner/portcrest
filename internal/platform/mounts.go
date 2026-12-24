package platform

import "strings"

// FillMounts reads mountinfo lines and attaches a removable mount and filesystem hint.
func FillMounts(devices []Observed, mountinfo string) {
	for _, line := range strings.Split(mountinfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		mount := unescape(fields[4])
		fstype := ""
		source := ""
		for i, field := range fields {
			if field == "-" && i+2 < len(fields) {
				fstype = fields[i+1]
				source = unescape(fields[i+2])
				break
			}
		}
		if !safeMount(mount) && !strings.HasPrefix(mount, "/run/usb-control/quarantine/") {
			continue
		}
		for i := range devices {
			if devices[i].Class != "storage" && devices[i].Class != "volume" {
				continue
			}
			if blockMatches(devices[i], source) {
				if devices[i].Mount == "" {
					devices[i].Mount = mount
				}
				devices[i].Mounts = append(devices[i].Mounts, mount)
				devices[i].Encrypted = EncryptionFromFS(fstype, source)
			}
		}
	}
}

func blockMatches(device Observed, source string) bool {
	if source == "" {
		return false
	}
	nodes := append([]string{}, device.Blocks...)
	if device.Block != "" {
		nodes = append(nodes, device.Block)
	}
	for _, node := range nodes {
		if node != "" && (source == node || strings.HasPrefix(source, node)) {
			return true
		}
	}
	return false
}

func unescape(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, `\040`, " "), `\011`, "\t")
}
