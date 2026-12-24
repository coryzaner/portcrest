package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/client"
)

func TestSpoolAppendAckAndReplay(t *testing.T) {
	dir := t.TempDir()
	spool := OpenSpool(dir)
	first, err := spool.MintID("ep1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := spool.MintID("ep1")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("client event ids collided")
	}
	if _, err := spool.Append([]client.Event{{ClientEventID: first, Type: "device.blocked"}, {ClientEventID: second, Type: "device.allowed"}}); err != nil {
		t.Fatal(err)
	}
	pending, err := spool.Pending(100)
	if err != nil || len(pending) != 2 || pending[0].ClientEventID != first {
		t.Fatalf("pending %+v %v", pending, err)
	}
	if err := spool.Ack([]string{first}); err != nil {
		t.Fatal(err)
	}
	again, err := spool.Pending(100)
	if err != nil || len(again) != 1 || again[0].ClientEventID != second {
		t.Fatalf("after ack %+v", again)
	}
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl.tmp")); !os.IsNotExist(err) {
		t.Fatal("temp spool file was left behind")
	}
}

func TestSpoolBoundRecordsOverflow(t *testing.T) {
	dir := t.TempDir()
	spool := OpenSpool(dir)
	spool.maxEvents = 2
	events := []client.Event{{ClientEventID: "a", Type: "device.blocked"}, {ClientEventID: "b", Type: "device.blocked"}, {ClientEventID: "c", Type: "device.blocked"}}
	dropped, err := spool.Append(events)
	if err != nil {
		t.Fatal(err)
	}
	if dropped == 0 {
		t.Fatal("expected overflow")
	}
	pending, err := spool.Pending(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range pending {
		if event.Type == "telemetry.spool_overflow" && strings.Contains(event.Detail, "dropped") {
			found = true
		}
	}
	if !found {
		t.Fatalf("overflow event missing: %+v", pending)
	}
}

func TestSpoolRewriteKeepsPreviousFile(t *testing.T) {
	dir := t.TempDir()
	spool := OpenSpool(dir)
	if _, err := spool.Append([]client.Event{{ClientEventID: "keep", Type: "device.blocked"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(spool.path())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spool.path()+".tmp", []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(spool.path())
	if err != nil || string(kept) != string(raw) {
		t.Fatal("a temp write changed the spool")
	}
}
