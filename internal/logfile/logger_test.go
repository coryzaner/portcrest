package logfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingLoggerCapsSizeAndRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	logger, err := Open(path, 120, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	logger.Write("sync ok")
	logger.Write("token=super-secret-token pin=123456")
	for i := 0; i < 20; i++ {
		logger.Printf("heartbeat %d with padding to force rotation........", i)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret-token") || strings.Contains(string(raw), "123456") {
		t.Fatalf("log leaked a secret: %s", raw)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatal("expected a rotated log file")
	}
	if _, err := os.Stat(path + ".4"); err == nil {
		t.Fatal("kept more rotated files than requested")
	}
}

func TestLogPathsPreferConfiguredOverrides(t *testing.T) {
	t.Setenv("PORTCREST_AGENT_LOG", "/tmp/custom-agent.log")
	t.Setenv("PORTCREST_TRAY_LOG", "/tmp/custom-tray.log")
	if AgentLogPath() != "/tmp/custom-agent.log" || TrayLogPath() != "/tmp/custom-tray.log" {
		t.Fatalf("agent %s tray %s", AgentLogPath(), TrayLogPath())
	}
}
