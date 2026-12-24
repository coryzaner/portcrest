package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func TestSysfsBlocksUnknownStorage(t *testing.T) {
	root := t.TempDir()
	writeDevice(t, root, "1-0", "1d6b", "0002", "hub", "09", "", "1")
	writeDevice(t, root, "1-1", "0b0d", "5501", "BLOCK", "00", "08", "1")
	writeDevice(t, root, "1-2", "046d", "c31c", "KB", "00", "03", "1")
	writeDevice(t, root, "1-3", "1a2b", "1001", "OK", "00", "08", "0")
	defaultPath := filepath.Join(root, "authorized_default")
	if err := os.WriteFile(defaultPath, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	devices, err := ScanSysfs(root)
	if err != nil {
		t.Fatal(err)
	}
	for i := range devices {
		if devices[i].Class == "keyboard" {
			devices[i].Baseline = true
		}
	}
	doc := policy.Document{
		USB: policy.USB{DefaultAction: "block", Rules: []policy.Rule{{
			ID: "old", Action: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "OK", Class: "storage",
		}}},
		Removable: policy.Removable{BlockExecution: true},
		Exceptions: []policy.Exception{{
			ID: "drive", Kind: "device", Access: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "OK",
			Owner: "security", Reason: "company drive",
		}},
	}
	if err := ApplyObserved(doc, nil, devices, Options{Subjects: []policy.AccessUser{{UPN: "a@example.com", SID: "S-1"}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := readTrim(filepath.Join(root, "1-3", "authorized")); got != "0" {
		t.Fatalf("storage without a scanner stayed authorized %q", got)
	}
	for i := range devices {
		if devices[i].Serial == "OK" {
			devices[i].Mount = "/media/ok"
		}
	}
	runner := &recordingRunner{}
	scanner := &orderScanner{runner: runner}
	if err := ApplyObserved(doc, nil, devices, Options{
		Subjects: []policy.AccessUser{{UPN: "a@example.com", SID: "S-1"}},
		Scanner:  scanner,
		Runner:   runner,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(scanner.paths) != 1 || scanner.paths[0] != "/media/ok" || !runner.remounted {
		t.Fatalf("scan %#v remount %v", scanner.paths, runner.remounted)
	}
	if got := readTrim(filepath.Join(root, "1-0", "authorized")); got != "1" {
		t.Fatalf("hub authorized %q", got)
	}
	if got := readTrim(filepath.Join(root, "1-1", "authorized")); got != "0" {
		t.Fatalf("blocked storage authorized %q", got)
	}
	if got := readTrim(filepath.Join(root, "1-2", "authorized")); got != "1" {
		t.Fatalf("baseline keyboard authorized %q", got)
	}
	if got := readTrim(filepath.Join(root, "1-3", "authorized")); got != "1" {
		t.Fatalf("allowed storage authorized %q", got)
	}
	if got := readTrim(defaultPath); got != "1" {
		t.Fatalf("authorized_default changed to %q", got)
	}
	rules := UdevRules(doc)
	if !strings.Contains(rules, `ATTR{bInterfaceClass}=="08", ATTR{authorized}="0"`) {
		t.Fatalf("udev rules:\n%s", rules)
	}
	if strings.Contains(rules, `idVendor`) || strings.Contains(rules, "authorized_default") {
		t.Fatalf("udev rules must not allow storage by vendor or change authorized_default:\n%s", rules)
	}
}

type recordingRunner struct {
	remounted bool
	err       error
}

func (r *recordingRunner) Run(name string, args ...string) error {
	if name == "mount" && strings.Contains(strings.Join(args, " "), "remount,ro,noexec,nodev,nosuid") {
		r.remounted = true
	}
	return r.err
}

type orderScanner struct {
	runner *recordingRunner
	paths  []string
}

func (s *orderScanner) Scan(path, _ string, maxAge time.Duration) ScanResult {
	if s.runner == nil || !s.runner.remounted || maxAge < 72*time.Hour {
		return ScanResult{Result: "failed"}
	}
	s.paths = append(s.paths, path)
	return ScanResult{Result: "clean"}
}

type cleanScanner struct{}

func (cleanScanner) Scan(string, string, time.Duration) ScanResult {
	return ScanResult{Result: "clean"}
}

func TestLinuxScansEveryPartitionBeforeAuthorize(t *testing.T) {
	root := t.TempDir()
	writeDevice(t, root, "1-3", "1a2b", "1001", "OK", "00", "08", "1")
	disk := filepath.Join(root, "1-3", "1-3:1.0", "host0", "target0:0:0", "0:0:0:0", "block", "sdb")
	if err := os.MkdirAll(filepath.Join(disk, "sdb1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(disk, "sdb1", "partition"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	devices, err := ScanSysfs(root)
	if err != nil {
		t.Fatal(err)
	}
	doc := policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "write"}}
	user := []policy.AccessUser{{UPN: "a@example.com", SID: "S-1"}}
	auth := filepath.Join(root, "1-3", "authorized")
	growing := &growingScanner{disk: disk, auth: auth}
	if err := ApplyObserved(doc, nil, devices, Options{Subjects: user, Scanner: growing}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !containsPath(growing.paths, "/dev/sdb1") || !containsPath(growing.paths, "/dev/sdb2") {
		t.Fatalf("paths %#v", growing.paths)
	}
	if growing.sawAuthorized == "1" {
		t.Fatal("interface was authorized during the scan")
	}
	if got := readTrim(auth); got != "1" {
		t.Fatalf("authorized after both partitions %q", got)
	}
	dirty := &pathScanner{fail: "/dev/sdb2"}
	if err := ApplyObserved(doc, nil, devices, Options{Subjects: user, Scanner: dirty}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !containsPath(dirty.paths, "/dev/sdb1") || !containsPath(dirty.paths, "/dev/sdb2") {
		t.Fatalf("dirty paths %#v", dirty.paths)
	}
	if got := readTrim(auth); got != "0" {
		t.Fatalf("dirty partition stayed authorized %q", got)
	}
	exempt := policy.Document{Exceptions: []policy.Exception{{
		ID: "ok", Kind: "device", Access: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "OK", ScanExempt: true,
		Owner: "security", Reason: "logged exempt",
	}}}
	if err := ApplyObserved(exempt, nil, devices, Options{Subjects: user}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := readTrim(auth); got != "1" {
		t.Fatalf("scan exempt authorized %q", got)
	}
	mounted := append([]Observed{}, devices...)
	for i := range mounted {
		mounted[i].Mount = "/media/ok"
	}
	called := false
	runner := &recordingRunner{err: os.ErrPermission}
	if err := ApplyObserved(doc, nil, mounted, Options{Subjects: user, Scanner: scanFunc(func(string, string, time.Duration) ScanResult {
		called = true
		return ScanResult{Result: "clean"}
	}), Runner: runner}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if called || readTrim(auth) == "1" {
		t.Fatalf("remount failure scanned %v authorized %q", called, readTrim(auth))
	}
}

type growingScanner struct {
	disk          string
	auth          string
	paths         []string
	sawAuthorized string
}

func (s *growingScanner) Scan(path, _ string, _ time.Duration) ScanResult {
	s.paths = append(s.paths, path)
	if len(s.paths) == 1 {
		part := filepath.Join(s.disk, "sdb2")
		if err := os.MkdirAll(part, 0o755); err != nil {
			return ScanResult{Result: "failed"}
		}
		if err := os.WriteFile(filepath.Join(part, "partition"), []byte("2\n"), 0o644); err != nil {
			return ScanResult{Result: "failed"}
		}
	}
	if readTrim(s.auth) == "1" {
		s.sawAuthorized = "1"
	}
	return ScanResult{Result: "clean"}
}

type pathScanner struct {
	fail  string
	paths []string
}

func (s *pathScanner) Scan(path, _ string, _ time.Duration) ScanResult {
	s.paths = append(s.paths, path)
	if path == s.fail {
		return ScanResult{Result: "infected"}
	}
	return ScanResult{Result: "clean"}
}

func containsPath(paths []string, want string) bool {
	for _, path := range paths {
		if path == want {
			return true
		}
	}
	return false
}

func TestMountGuard(t *testing.T) {
	if safeMount("/") || safeMount("/boot/efi") || safeMount("") || safeMount("/media/../etc") {
		t.Fatal("unsafe mount was accepted")
	}
	if !safeMount("/media/usb") || !safeMount("/Volumes/Client") {
		t.Fatal("expected a removable mount")
	}
	plain := false
	if EncryptionFromFS("vfat", "") == nil || *EncryptionFromFS("vfat", "") != plain {
		t.Fatal("vfat should be plaintext")
	}
	if EncryptionFromFS("crypto_LUKS", "CRYPT-LUKS-abc") == nil || !*EncryptionFromFS("crypto_LUKS", "CRYPT-LUKS-abc") {
		t.Fatal("luks should be encrypted")
	}
}

func writeDevice(t *testing.T, root, name, vendor, product, serial, deviceClass, iface, authorized string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(dir, name+":1.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"idVendor": vendor, "idProduct": product, "serial": serial, "bDeviceClass": deviceClass,
		"product": name, "authorized": authorized,
	}
	for file, value := range files {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if iface != "" {
		if err := os.WriteFile(filepath.Join(dir, name+":1.0", "bInterfaceClass"), []byte(iface+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if iface == "03" {
			if err := os.WriteFile(filepath.Join(dir, name+":1.0", "bInterfaceProtocol"), []byte("01\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
