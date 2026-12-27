package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

type Options struct {
	Strict     bool
	StrictPath string
	RulesPath  string
	Runner     Runner
	WifiName   string
	DryRun     bool
	Subjects   []policy.AccessUser
	EndpointID string
	Hostname   string
	Scanner    Scanner
	Confirmed  string
	Compliance     string
	EndpointGroups []string
}

type ScanResult struct {
	Result string
	Detail string
}

type Scanner interface {
	Scan(path, mode string, maxAge time.Duration) ScanResult
}

type Runner interface {
	Run(name string, args ...string) error
}

type Event struct {
	Type     string
	Decision string
	RuleID   string
	RuleName string
	Detail   string
	ReadOnly bool
	Device   policy.Device
}

func ApplyObserved(doc policy.Document, grants []policy.Grant, devices []Observed, opts Options, now time.Time) error {
	computer := policy.AccessComputer{EndpointID: opts.EndpointID, Hostname: opts.Hostname, Compliance: opts.Compliance, GroupIDs: opts.EndpointGroups}
	maxAge := time.Duration(doc.Scan.MaxSignatureAgeHours) * time.Hour
	if maxAge <= 0 {
		maxAge = 72 * time.Hour
	}
	for _, effect := range Effects(doc, grants, devices, now, opts.Subjects, computer) {
		if effect.Device.SysPath == "" && effect.Device.Interface == "" {
			continue
		}
		authorize := effect.Authorize
		if authorize && (effect.ScanMode == "enforce" || effect.ScanMode == "learn" || doc.DLP.Enabled) {
			mode := effect.ScanMode
			if mode == "" {
				mode = "enforce"
			}
			if !storageReleased(doc, effect.Device, opts.Subjects, opts.Scanner, mode, maxAge, opts.Runner, now) {
				authorize = false
				effect.Deauthorize = true
			}
		}
		switch {
		case effect.Deauthorize && !authorize:
			if err := writeAuthorized(effect.Device, "0"); err != nil {
				return err
			}
		case authorize:
			if err := writeAuthorized(effect.Device, "1"); err != nil {
				return err
			}
		}
		if effect.Remount != "" && opts.Runner != nil && authorize {
			if err := opts.Runner.Run("mount", "-o", "remount,"+effect.MountOpts, effect.Remount); err != nil {
				return fmt.Errorf("remount %s: %w", effect.Remount, err)
			}
		}
	}
	if opts.RulesPath != "" {
		if err := os.MkdirAll(filepath.Dir(opts.RulesPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(opts.RulesPath, []byte(UdevRules(doc)), 0o644); err != nil {
			return err
		}
	}
	if opts.Strict {
		if opts.StrictPath == "" {
			return fmt.Errorf("strict USB default deny needs a path")
		}
		if err := os.WriteFile(opts.StrictPath, []byte("0\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// scansClean quarantines the volume, then requires a clean result for every current partition.
// A partition that appears during the scan is included before the device is authorized.
func scansClean(device Observed, scanner Scanner, mode string, maxAge time.Duration, runner Runner) bool {
	if mode == "skip" {
		return true
	}
	if scanner == nil {
		return false
	}
	seen := map[string]bool{}
	for round := 0; round < 4; round++ {
		if !holdForScan(device, runner) {
			return false
		}
		targets := scanTargets(device)
		if len(targets) == 0 {
			return false
		}
		added := false
		for _, path := range targets {
			if seen[path] {
				continue
			}
			added = true
			if scanner.Scan(path, mode, maxAge).Result != "clean" {
				return false
			}
			seen[path] = true
		}
		if !added || covers(seen, scanTargets(device)) {
			return true
		}
	}
	return false
}

func covers(seen map[string]bool, paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		if !seen[path] {
			return false
		}
	}
	return true
}

func holdForScan(device Observed, runner Runner) bool {
	var mounts []string
	seen := map[string]bool{}
	for _, mount := range append([]string{device.Mount}, device.Mounts...) {
		if mount == "" || seen[mount] || !unixMount(mount) {
			continue
		}
		seen[mount] = true
		mounts = append(mounts, mount)
	}
	if len(mounts) > 0 {
		if runner == nil {
			return false
		}
		for _, mount := range mounts {
			if err := runner.Run("mount", "-o", "remount,ro,noexec,nodev,nosuid", mount); err != nil {
				return false
			}
		}
		return true
	}
	if device.SysPath != "" || device.Interface != "" {
		if err := writeAuthorized(device, "0"); err != nil {
			return false
		}
	}
	return true
}

func scanTargets(device Observed) []string {
	var paths []string
	if device.SysPath != "" {
		paths = leafPaths(blockNodes(device.SysPath))
	}
	if len(paths) == 0 {
		paths = append(paths, device.Blocks...)
		if device.Block != "" {
			paths = append(paths, device.Block)
		}
	}
	if len(paths) == 0 {
		if device.Mount != "" {
			paths = append(paths, device.Mount)
		}
		paths = append(paths, device.Mounts...)
	}
	seen := map[string]bool{}
	var out []string
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] || !scanPathOK(path) {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	sort.Strings(out)
	return preferVolumeGUID(out)
}

func preferVolumeGUID(paths []string) []string {
	var volumes []string
	for _, path := range paths {
		if strings.HasPrefix(strings.ToUpper(path), `\\?\VOLUME{`) {
			volumes = append(volumes, path)
		}
	}
	if len(volumes) == 0 {
		return paths
	}
	return volumes
}

func scanPathOK(path string) bool {
	if path == "" || strings.Contains(path, "..") || strings.ContainsAny(path, "\n\r") || strings.HasPrefix(path, "/sys") {
		return false
	}
	if strings.HasPrefix(path, "/dev/") || safeMount(path) {
		return true
	}
	if len(path) >= 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/') {
		return path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z'
	}
	upper := strings.ToUpper(path)
	return strings.HasPrefix(upper, `\\?\VOLUME{`) || strings.HasPrefix(upper, `\\.\PHYSICALDRIVE`)
}

func writeAuthorized(device Observed, value string) error {
	if device.Interface != "" {
		if err := SetAuthorized(device.Interface, value); err != nil && device.SysPath == "" {
			return err
		}
	}
	if device.SysPath != "" && (device.Interface == "" || device.OnlyInterface) {
		return SetAuthorized(device.SysPath, value)
	}
	return nil
}

func EventsFrom(doc policy.Document, grants []policy.Grant, devices []Observed, now time.Time, users []policy.AccessUser, computer policy.AccessComputer) []Event {
	var events []Event
	for _, effect := range Effects(doc, grants, devices, now, users, computer) {
		if effect.Device.Hub || effect.Decision.Action == "" {
			continue
		}
		kind := "device.allowed"
		if effect.Decision.Action == policy.Block {
			kind = "device.blocked"
		} else if effect.Decision.Action == policy.Audit {
			kind = "device.audited"
		}
		events = append(events, Event{
			Type: kind, Decision: string(effect.Decision.Action), RuleID: effect.Decision.RuleID, RuleName: effect.Decision.RuleName, Detail: effect.Decision.Reason, ReadOnly: effect.Decision.ReadOnly,
			Device: policy.Device{
				VendorID: effect.Device.VendorID, ProductID: effect.Device.ProductID, Serial: effect.Device.Serial,
				Class: effect.Device.Class, Name: effect.Device.Name, Encrypted: effect.Device.Encrypted, Baseline: effect.Device.Baseline,
			},
		})
	}
	return events
}
