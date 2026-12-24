package agent

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestSignedCacheRejectsEdits(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenCache(dir, public); ok {
		t.Fatal("missing cache should not open")
	}
	body := `{"grants":[],"policy":{"channels":{"adb":"block"}},"policyId":"pol","subjects":[],"version":1}`
	if err := SealCache(dir, body, ed25519.Sign(private, []byte(body))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cache.key")); !os.IsNotExist(err) {
		t.Fatal("cache.key should not exist")
	}
	got, ok := OpenCache(dir, public)
	if !ok || got.PolicyID != "pol" || got.Version != 1 {
		t.Fatalf("opened %#v %v", got, ok)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, ok := OpenCache(dir, other); ok {
		t.Fatal("another key was accepted")
	}
	path := filepath.Join(dir, "cache.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[20] ^= 0x1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenCache(dir, public); ok {
		t.Fatal("edited cache was accepted")
	}
}

func TestStateFileIsPrivate(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{Token: "secret-token", EndpointID: "ep", SigningKey: "abc"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dirInfo.Mode().Perm())
	}
	got, err := Load(dir)
	if err != nil || got.Token != "secret-token" || got.EndpointID != "ep" {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestStatusHidesLocalSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep", Token: "secret-token", KeyPEM: "PRIVATE KEY"}); err != nil {
		t.Fatal(err)
	}
	resp := LocalHandler(dir)(ipc.Peer{OK: true, PID: 1}, ipc.Request{Op: "status"})
	raw, _ := json.Marshal(resp)
	if !resp.OK || strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("%s", raw)
	}
}
