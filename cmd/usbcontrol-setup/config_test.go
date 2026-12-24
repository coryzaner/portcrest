package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/setupcfg"
)

func TestCLIOverridesEmbeddedToken(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "PortCrest-Setup.exe")
	stamped, err := setupcfg.Stamp([]byte("MZ"), setupcfg.Payload{
		Token: "embedded-token", Gateway: "https://embedded.example:8444", Console: "https://console.example",
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, stamped, 0o600); err != nil {
		t.Fatal(err)
	}
	payload, ok := setupcfg.Parse(stamped)
	if !ok || payload.Token != "embedded-token" {
		t.Fatalf("%#v", payload)
	}
	cfg := loadSetupConfig([]string{"--token", "cli-token", "--server", "https://cli.example:8444"})
	if cfg.Token != "cli-token" || cfg.Server != "https://cli.example:8444" {
		t.Fatalf("%#v", cfg)
	}
	if payload.Expired(time.Now().Add(2*time.Hour)) != true {
		t.Fatal("expected embedded token to expire")
	}
}
