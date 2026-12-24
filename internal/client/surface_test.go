package client

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"usbcontrol.dev/agent/internal/scan"
)

func TestSurfaceWritesStatusAndHooks(t *testing.T) {
	ResetHooks()
	t.Cleanup(ResetHooks)
	dir := t.TempDir()
	var tray, toast scan.Status
	RegisterTray(func(status scan.Status) { tray = status })
	RegisterToast(func(status scan.Status) { toast = status })
	var buf bytes.Buffer
	Surface{Dir: dir, Out: &buf}.Emit(scan.WaitingStatus())
	if buf.String() != scan.WaitingMessage+"\n" {
		t.Fatal(buf.String())
	}
	if tray.Message != scan.WaitingMessage || toast.Message != scan.WaitingMessage {
		t.Fatalf("hooks %+v %+v", tray, toast)
	}
	got, err := ReadStatus(dir)
	if err != nil || got.Message != scan.WaitingMessage {
		t.Fatal(err, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "scan-status.json")); err != nil {
		t.Fatal(err)
	}
}
