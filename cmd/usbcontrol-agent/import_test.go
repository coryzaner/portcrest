package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/scan"
)

func TestImportSignaturesCommand(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(t.TempDir(), "daily.cvd")
	body := []byte("airgap-daily")
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	expected := hex.EncodeToString(sum[:])
	if err := importSignatures([]string{"--file", file, "--sha256", expected, "--dir", dir}); err != nil {
		t.Fatal(err)
	}
	local, ok := scan.VerifiedLocal(dir)
	if !ok || local.SHA256 != expected || local.Source != "cli" {
		t.Fatalf("imported %#v %v", local, ok)
	}
	if err := importSignatures([]string{"--file", file, "--sha256", strings.Repeat("ab", 32), "--dir", dir}); err == nil {
		t.Fatal("mismatched checksum was imported")
	}
	kept, ok := scan.VerifiedLocal(dir)
	if !ok || kept.SHA256 != expected {
		t.Fatal("mismatch replaced the imported bundle")
	}
	if err := importSignatures([]string{}); err == nil {
		t.Fatal("missing file was accepted")
	}
}
