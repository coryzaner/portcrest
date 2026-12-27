package platform

import (
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

type Observed struct {
	VendorID      string
	ProductID     string
	Serial        string
	Class         string
	Name          string
	SysPath       string
	Interface     string
	OnlyInterface bool
	Mount         string
	Mounts        []string
	Block         string
	Blocks        []string
	Instance      string
	Authorized    string
	Hub           bool
	Encrypted     *bool
	Baseline      bool
	Bus           string
	Bytes         int64
}

type Effect struct {
	Device      Observed
	Decision    policy.Decision
	Deauthorize bool
	Authorize   bool
	Remount     string
	MountOpts   string
	ScanMode    string
}

func Effects(doc policy.Document, grants []policy.Grant, devices []Observed, now time.Time, users []policy.AccessUser, computer policy.AccessComputer) []Effect {
	out := make([]Effect, 0, len(devices))
	for _, device := range devices {
		if device.Hub || device.Class == "hub" {
			out = append(out, Effect{Device: device})
			continue
		}
		var decision policy.Decision
		scanMode := ""
		if device.Class == "storage" || device.Class == "volume" {
			decision, scanMode = storageDecision(doc, grants, device, now, users, computer)
		} else {
			var person *policy.AccessUser
			if len(users) > 0 {
				person = &users[0]
			}
			decision = policy.ApplyGrant(policy.EvaluateWith(doc, policy.Device{
				VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class,
				Name: device.Name, Encrypted: device.Encrypted, Baseline: device.Baseline,
			}, policy.CompoundContext{User: person, Endpoint: computer, Groups: computer.GroupIDs}), grants, policy.Device{
				VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class, Baseline: device.Baseline,
			}, now)
		}
		effect := Effect{Device: device, Decision: decision, ScanMode: scanMode}
		baselineKeyboard := device.Class == "keyboard" && device.Baseline
		if decision.Action == policy.Block && !baselineKeyboard {
			effect.Deauthorize = true
		}
		if decision.Action != policy.Block && (device.Class == "storage" || device.Class == "volume") {
			effect.Authorize = true
			if scanMode == "" {
				effect.ScanMode = "enforce"
			}
		}
		if (device.Class == "storage" || device.Class == "volume") && decision.Action != policy.Block && unixMount(device.Mount) {
			opts := []string{"nodev", "nosuid"}
			if decision.ReadOnly || decision.Action == policy.Audit {
				opts = append([]string{"ro"}, opts...)
			}
			if decision.NoExec || decision.Action == policy.Audit {
				opts = append(opts, "noexec")
			}
			effect.Remount = device.Mount
			effect.MountOpts = strings.Join(opts, ",")
		}
		out = append(out, effect)
	}
	return out
}

func storageDecision(doc policy.Document, grants []policy.Grant, device Observed, now time.Time, users []policy.AccessUser, computer policy.AccessComputer) (policy.Decision, string) {
	active := policy.ActiveSessions(users)
	if len(active) == 0 {
		return policy.Decision{Action: policy.Block, Reason: "no signed-in user"}, "skip"
	}
	target := policy.AccessDevice{VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial}
	observed := policy.Device{
		VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class,
		Name: device.Name, Encrypted: device.Encrypted, Baseline: device.Baseline,
	}
	decisions := make([]policy.StorageDecision, 0, len(active))
	for i := range active {
		person := active[i]
		storage := policy.DecideStorage(doc, &person, target, computer, grants, now)
		if compound, ok := policy.EvaluateCompound(doc.Compound, observed, policy.CompoundContext{User: &person, Endpoint: computer, Groups: computer.GroupIDs, Posture: postureFlags(computer)}); ok {
			if compound.Action == policy.Block {
				storage = policy.StorageDecision{Access: policy.LevelBlock, Tier: "compound", Reason: compound.Reason, Scan: storage.Scan}
			} else if compound.ReadOnly && storage.Access == policy.LevelWrite {
				storage.Access = policy.LevelRead
				storage.Reason = compound.Reason
			} else if compound.Action == policy.Allow && storage.Access == policy.LevelBlock && storage.Tier != "deny" {
				storage.Access = policy.LevelWrite
				storage.Reason = compound.Reason
			}
		}
		decisions = append(decisions, policy.ConstrainStorageWith(doc, storage, observed, person, computer.Compliance, computer))
	}
	chosen := policy.CombineStorage(decisions)
	return policy.DecisionFromStorage(doc, chosen), chosen.Scan
}

func postureFlags(computer policy.AccessComputer) []string {
	var flags []string
	compliance := strings.ToLower(strings.TrimSpace(computer.Compliance))
	if compliance != "" {
		flags = append(flags, compliance)
		if compliance == "compliant" {
			flags = append(flags, "intune-compliant")
		}
		if compliance == "noncompliant" || compliance == "non-compliant" {
			flags = append(flags, "intune-noncompliant")
		}
	}
	flags = append(flags, PatchPostureFlags...)
	return flags
}

// PatchPostureFlags is filled by the agent after patch inventory sync.
var PatchPostureFlags []string

func safeMount(path string) bool {
	return unixMount(path) || windowsVolumePath(strings.TrimSpace(path))
}

func unixMount(path string) bool {
	raw := strings.TrimSpace(path)
	if raw == "" || raw == "/" || strings.ContainsAny(raw, "\n\r") || strings.Contains(raw, "..") {
		return false
	}
	cleaned := strings.TrimRight(raw, "/")
	if cleaned == "" || cleaned == "/" || filepath.Clean(cleaned) != cleaned {
		return false
	}
	for _, prefix := range []string{"/media/", "/mnt/", "/run/media/", "/Volumes/", "/run/usb-control/quarantine/"} {
		if strings.HasPrefix(cleaned, prefix) && cleaned != prefix[:len(prefix)-1] {
			return true
		}
	}
	return false
}

// windowsVolumePath accepts a removable drive root or a volume GUID path.
// The system drive, UNC shares, and anything below the root are rejected.
func windowsVolumePath(path string) bool {
	if strings.HasPrefix(path, `\\`) {
		return volumeGUIDPath(path)
	}
	if len(path) != 3 || path[1] != ':' || path[2] != '\\' {
		return false
	}
	letter := path[0]
	if letter == 'C' || letter == 'c' {
		return false
	}
	return (letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z')
}

func volumeGUIDPath(path string) bool {
	const prefix = `\\?\Volume{`
	if len(path) < len(prefix)+38 || !strings.EqualFold(path[:len(prefix)], prefix) {
		return false
	}
	rest := path[len(prefix):]
	end := strings.IndexByte(rest, '}')
	if end < 0 {
		return false
	}
	if rest[end:] != `}\` {
		return false
	}
	return guidText(rest[:end])
}

func guidText(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 5 {
		return false
	}
	widths := []int{8, 4, 4, 4, 12}
	for i, part := range parts {
		if len(part) != widths[i] {
			return false
		}
		for _, r := range part {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return false
			}
		}
	}
	return true
}

func EncryptionFromFS(fstype, uuid string) *bool {
	upper := strings.ToUpper(uuid)
	if strings.Contains(upper, "CRYPT-LUKS") || fstype == "crypto_LUKS" {
		value := true
		return &value
	}
	switch fstype {
	case "vfat", "ntfs", "exfat", "ext4", "ext3", "ext2", "xfs":
		value := false
		return &value
	default:
		return nil
	}
}
