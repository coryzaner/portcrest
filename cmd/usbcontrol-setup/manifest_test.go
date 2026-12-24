package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestRequiresAdministrator(t *testing.T) {
	raw, err := os.ReadFile("portcrest.manifest")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `level="requireAdministrator"`) {
		t.Fatal("setup manifest must request requireAdministrator so Windows shows the UAC prompt")
	}
	if strings.Contains(text, `level="asInvoker"`) {
		t.Fatal("setup manifest still uses asInvoker")
	}
}

func TestBuiltSetupEmbedsUACManifest(t *testing.T) {
	candidates := []string{
		filepath.Join("..", "..", "public", "downloads", "PortCrest-Setup.exe"),
		os.Getenv("PORTCREST_SETUP_EXE"),
	}
	var raw []byte
	for _, path := range candidates {
		if path == "" {
			continue
		}
		body, err := os.ReadFile(path)
		if err == nil && len(body) > 64 {
			raw = body
			break
		}
	}
	if len(raw) == 0 {
		t.Skip("PortCrest-Setup.exe has not been built yet")
	}
	if raw[0] != 'M' || raw[1] != 'Z' {
		t.Fatal("setup binary is not a PE file")
	}
	text := string(raw)
	if !strings.Contains(text, "requireAdministrator") {
		t.Fatal("built PortCrest-Setup.exe does not contain the requireAdministrator manifest")
	}
}
