package platform

import (
	"strings"
	"unicode/utf16"
)

// Volume is a mounted path plus the raw mount-manager hint used to match it to a USB serial.
type Volume struct {
	Path string
	Hint string
}

func attachVolumes(devices []Observed, volumes []Volume) {
	for i := range devices {
		if devices[i].Class != "storage" && devices[i].Class != "volume" {
			continue
		}
		var paths []string
		seen := map[string]bool{}
		for _, volume := range volumes {
			if volume.Path == "" || seen[volume.Path] || !volumeMatches(devices[i], volume) {
				continue
			}
			seen[volume.Path] = true
			paths = append(paths, volume.Path)
		}
		if len(paths) == 0 {
			continue
		}
		devices[i].Blocks = append(devices[i].Blocks, paths...)
		if devices[i].Mount == "" {
			devices[i].Mount = paths[0]
		}
		devices[i].Mounts = append(devices[i].Mounts, paths...)
	}
}

func volumeMatches(device Observed, volume Volume) bool {
	hint := strings.ToUpper(volume.Hint)
	if hint == "" {
		return false
	}
	serial := strings.ToUpper(strings.TrimSpace(device.Serial))
	if len(serial) >= 4 && strings.Contains(hint, serial) {
		return true
	}
	instance := strings.ToUpper(strings.TrimSpace(device.Instance))
	return instance != "" && strings.Contains(hint, instance)
}

func volumePath(name string) string {
	if strings.HasPrefix(name, `\DosDevices\`) {
		letter := strings.TrimPrefix(name, `\DosDevices\`)
		if len(letter) == 2 && letter[1] == ':' {
			return letter + `\`
		}
	}
	upper := strings.ToUpper(name)
	index := strings.Index(upper, "VOLUME{")
	if index >= 0 {
		id := name[index:]
		id = strings.TrimRight(id, `\`)
		return `\\?\` + id + `\`
	}
	return ""
}

func decodeMountHint(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	if len(raw)%2 == 1 {
		raw = raw[:len(raw)-1]
	}
	words := make([]uint16, len(raw)/2)
	for i := range words {
		words[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
	}
	return strings.Trim(string(utf16.Decode(words)), "\x00 ")
}
