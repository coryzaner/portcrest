package platform

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func ScanSysfs(root string) ([]Observed, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var devices []Observed
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		vendor := readTrim(filepath.Join(dir, "idVendor"))
		if vendor == "" {
			continue
		}
		devices = append(devices, observeSysfs(dir, entry.Name(), vendor)...)
	}
	if root == "/sys/bus/usb/devices" {
		if raw, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
			FillMounts(devices, string(raw))
		}
	}
	return devices, nil
}

func observeSysfs(dir, name, vendor string) []Observed {
	base := Observed{
		VendorID:   vendor,
		ProductID:  readTrim(filepath.Join(dir, "idProduct")),
		Serial:     readTrim(filepath.Join(dir, "serial")),
		Name:       firstNonEmpty(readTrim(filepath.Join(dir, "product")), readTrim(filepath.Join(dir, "manufacturer"))),
		SysPath:    dir,
		Instance:   name,
		Authorized: readTrim(filepath.Join(dir, "authorized")),
		Bus:        "usb",
	}
	leaves := leafPaths(blockNodes(dir))
	if len(leaves) > 0 {
		base.Block = leaves[0]
		base.Blocks = leaves
	} else if name := readTrim(filepath.Join(dir, "blockname")); name != "" {
		base.Block = "/dev/" + name
		base.Blocks = []string{base.Block}
	}
	base.Bytes = blockBytes(dir)
	if readTrim(filepath.Join(dir, "bDeviceClass")) == "09" {
		base.Class = "hub"
		base.Hub = true
		return []Observed{base}
	}
	children, _ := os.ReadDir(dir)
	var ifaces []string
	for _, child := range children {
		iface := filepath.Join(dir, child.Name())
		if readTrim(filepath.Join(iface, "bInterfaceClass")) != "" {
			ifaces = append(ifaces, iface)
		}
	}
	if len(ifaces) == 0 {
		class, hub := ClassifyInterface(readTrim(filepath.Join(dir, "bDeviceClass")), "", "", nil, hasBlock(dir))
		base.Class = class
		base.Hub = hub
		return []Observed{base}
	}
	var devices []Observed
	for _, iface := range ifaces {
		report, _ := os.ReadFile(filepath.Join(iface, "report_descriptor"))
		class, hub := ClassifyInterface(
			readTrim(filepath.Join(iface, "bInterfaceClass")),
			readTrim(filepath.Join(iface, "bInterfaceSubClass")),
			readTrim(filepath.Join(iface, "bInterfaceProtocol")),
			report,
			hasBlock(dir),
		)
		item := base
		item.Class = class
		item.Hub = hub
		item.Interface = iface
		item.OnlyInterface = len(ifaces) == 1
		if class == "storage" || class == "volume" {
			item.Encrypted = encryptionHint(dir)
		}
		devices = append(devices, item)
		if hub {
			break
		}
	}
	return devices
}

func hasBlock(dir string) bool {
	return blockPath(dir) != ""
}

func blockPath(dir string) string {
	leaves := leafPaths(blockNodes(dir))
	if len(leaves) > 0 {
		return leaves[0]
	}
	if name := readTrim(filepath.Join(dir, "blockname")); name != "" {
		return "/dev/" + name
	}
	return ""
}

type blockEntry struct {
	path      string
	partition bool
}

func blockNodes(dir string) []blockEntry {
	if dir == "" {
		return nil
	}
	var nodes []blockEntry
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry == nil || !entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if name == "" || strings.Contains(name, "..") {
			return nil
		}
		if filepath.Base(filepath.Dir(path)) == "block" {
			nodes = append(nodes, blockEntry{path: "/dev/" + name})
		}
		if readTrim(filepath.Join(path, "partition")) != "" {
			nodes = append(nodes, blockEntry{path: "/dev/" + name, partition: true})
		}
		return nil
	})
	return nodes
}

func leafPaths(nodes []blockEntry) []string {
	parts := map[string]bool{}
	disks := map[string]bool{}
	for _, node := range nodes {
		if node.path == "" {
			continue
		}
		if node.partition {
			parts[node.path] = true
		} else {
			disks[node.path] = true
		}
	}
	chosen := disks
	if len(parts) > 0 {
		chosen = parts
	}
	out := make([]string, 0, len(chosen))
	for path := range chosen {
		out = append(out, path)
	}
	sort.Strings(out)
	return out
}

func blockBytes(dir string) int64 {
	matches, _ := filepath.Glob(filepath.Join(dir, "*", "*", "block", "*", "size"))
	if len(matches) == 0 {
		return 0
	}
	raw := readTrim(matches[0])
	var sectors int64
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0
		}
		sectors = sectors*10 + int64(c-'0')
	}
	return sectors * 512
}

func encryptionHint(dir string) *bool {
	fs := readTrim(filepath.Join(dir, "fstype"))
	if fs == "" {
		return nil
	}
	return EncryptionFromFS(fs, fs)
}

func SetAuthorized(dir, value string) error {
	return os.WriteFile(filepath.Join(dir, "authorized"), []byte(value+"\n"), 0o644)
}

func readTrim(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
