package logfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentStderrPathUsesDataDirectory(t *testing.T) {
	t.Setenv("PORTCREST_AGENT_STDERR", "")
	got := AgentStderrPath(`C:\ProgramData\USB Control`)
	want := filepath.Join(`C:\ProgramData\USB Control`, "logs", "agent-stderr.log")
	if got != want {
		t.Fatalf("stderr path = %s, want %s", got, want)
	}
}

func TestRotateIfLargerBoundsCrashLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-stderr.log")
	if err := os.WriteFile(path, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RotateIfLarger(path, 32, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("current stderr log should have been rotated away")
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatal("expected rotated stderr log")
	}
}
