package dlp

import (
	"os"
	"testing"
)

func writeFile(path string, raw []byte) error {
	return os.WriteFile(path, raw, 0o600)
}

func TestMagicMismatchCatchesRenamedExecutables(t *testing.T) {
	kind, bad := MagicMismatch("notes.txt", []byte{'M', 'Z', 0x90, 0x00})
	if !bad || kind != "pe" {
		t.Fatalf("renamed exe = %s %v", kind, bad)
	}
	if _, bad := MagicMismatch("photo.jpg", []byte{0xff, 0xd8, 0xff, 0xe0}); bad {
		t.Fatal("a real jpeg must match its extension")
	}
}

func TestInspectConfiguredHonorsPolicyToggles(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/notes.txt"
	if err := writeFile(path, []byte{'M', 'Z', 0x90, 0x00}); err != nil {
		t.Fatal(err)
	}
	off, err := InspectConfigured(path, nil, "off", "off")
	if err != nil || len(off) != 0 {
		t.Fatalf("inspect off = %#v %v", off, err)
	}
	blocked, err := InspectConfigured(path, nil, "block", "off")
	if err != nil || len(blocked) != 1 || blocked[0].Detector != "magic-byte" || blocked[0].Action != "block" {
		t.Fatalf("magic block = %#v %v", blocked, err)
	}
}
