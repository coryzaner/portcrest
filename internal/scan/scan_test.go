package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecideFailsClosed(t *testing.T) {
	maxAge := 72 * time.Hour
	fresh := Probe{Name: "clamav", Version: "1.4.1", SignatureVersion: "27000", SignatureKnown: true, SignatureAge: 2 * time.Hour, FilesScanned: 4}
	if got := Decide(fresh, nil, nil, maxAge); got.Result != "clean" || got.Engine != "clamav" || got.FilesScanned != 4 {
		t.Fatalf("%#v", got)
	}
	stale := fresh
	stale.SignatureAge = 96 * time.Hour
	if got := Decide(stale, nil, nil, maxAge); got.Result != "failed" {
		t.Fatalf("stale signatures must fail closed, got %s", got.Result)
	}
	unknown := fresh
	unknown.SignatureKnown = false
	if got := Decide(unknown, nil, nil, maxAge); got.Result != "failed" {
		t.Fatal(got.Result)
	}
	passive := Probe{Name: "defender", Passive: true, ThirdParty: true}
	fallback := fresh
	if got := Decide(passive, &fallback, nil, maxAge); got.Result != "clean" || got.Engine != "clamav" {
		t.Fatalf("passive defender should fall back, %#v", got)
	}
	if got := Decide(passive, nil, nil, maxAge); got.Result != "failed" {
		t.Fatal("no fallback fails closed")
	}
	infected := fresh
	infected.Detections = []Detection{{Name: "Win.Test", SHA256: "abc", Path: "a.txt"}}
	if got := Decide(infected, nil, nil, maxAge); got.Result != "infected" || len(got.Detections) != 1 {
		t.Fatal(got.Result)
	}
	yara := Probe{Name: "yara", SignatureKnown: true, SignatureAge: time.Hour, Detections: []Detection{{Name: "custom"}}}
	if got := Decide(fresh, nil, &yara, maxAge); got.Result != "infected" || !strings.Contains(got.Engine, "yara") {
		t.Fatalf("%#v", got)
	}
	missingYara := Probe{Name: "yara", Missing: true}
	if got := Decide(fresh, nil, &missingYara, maxAge); got.Result != "failed" {
		t.Fatal("enabled yara that is missing fails closed")
	}
	defender := Probe{Name: "defender", SignatureKnown: true, SignatureAge: time.Hour, OperationalOK: true}
	if got := Decide(defender, nil, nil, maxAge); got.Result != "clean" {
		t.Fatal(got.Result)
	}
	defender.OperationalOK = false
	if got := Decide(defender, nil, nil, maxAge); got.Result != "failed" {
		t.Fatal("defender needs a matching operational event")
	}
	timed := fresh
	timed.TimedOut = true
	if got := Decide(timed, nil, nil, maxAge); got.Result != "incomplete" {
		t.Fatal(got.Result)
	}
}

func TestCommandsStayLocal(t *testing.T) {
	joined := strings.Join(append(append(DefenderArgs(`C:\usb`), ClamArgs("/media/usb")...), YaraArgs("rules.yar", "/media/usb")...), " ")
	for _, banned := range []string{"virustotal", "MAPS", "cloud", "submit"} {
		if strings.Contains(strings.ToLower(joined), strings.ToLower(banned)) {
			t.Fatalf("command line mentions %s: %s", banned, joined)
		}
	}
	if !strings.Contains(joined, "--fdpass") || !strings.Contains(joined, "Start-MpScan") {
		t.Fatal(joined)
	}
	files, found := ParseClamAV("/media/usb/a.txt: Eicar-Test-Signature FOUND\nScanned files: 3\n")
	if files != 3 || len(found) != 1 || found[0].Name != "Eicar-Test-Signature" {
		t.Fatalf("%d %#v", files, found)
	}
}

func TestSignatureAge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "daily.cvd")
	if err := os.WriteFile(path, []byte("db"), 0o644); err != nil {
		t.Fatal(err)
	}
	age, ok := SignatureAge([]string{path}, time.Now().Add(time.Hour))
	if !ok || age < time.Minute {
		t.Fatalf("age %s ok %v", age, ok)
	}
	if _, ok := SignatureAge([]string{filepath.Join(dir, "missing.cvd")}, time.Now()); ok {
		t.Fatal("missing database should be unknown")
	}
}
