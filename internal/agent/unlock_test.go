package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

func TestUnlockRejectsTamperReuseAndWrongUser(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	state := State{EndpointID: "ep_test", SigningKey: base64.StdEncoding.EncodeToString(public)}
	if err := Save(dir, state); err != nil {
		t.Fatal(err)
	}
	user := policy.AccessUser{UPN: "user@example.com", SID: "S-1-5-21-1"}
	device := policy.Device{VendorID: "1a2b", ProductID: "1001", Serial: "OK-1", Class: "storage"}
	token := signToken(t, private, tokenClaims("ep_test", "user@example.com", "S-1-5-21-1", "nonce-1", 2_000_000_000))
	now := time.Unix(1_900_000_000, 0)
	until, err := ApplyUnlock(dir, token, device, user, now)
	if err != nil || until == "" {
		t.Fatal(err)
	}
	if _, err := ApplyUnlock(dir, token, device, user, now); err == nil {
		t.Fatal("reused nonce was accepted")
	}
	tampered := token[:len(token)-2] + "aa"
	if _, err := ApplyUnlock(dir, tampered, device, user, now); err == nil {
		t.Fatal("tampered token was accepted")
	}
	other := signToken(t, private, tokenClaims("ep_test", "other@example.com", "S-1-5-21-9", "nonce-2", 2_000_000_000))
	if _, err := ApplyUnlock(dir, other, device, user, now); err == nil {
		t.Fatal("wrong user was accepted")
	}
	expired := signToken(t, private, tokenClaims("ep_test", "user@example.com", "S-1-5-21-1", "nonce-3", 1_800_000_000))
	if _, err := ApplyUnlock(dir, expired, device, user, now); err == nil {
		t.Fatal("expired token was accepted")
	}
	for i := 0; i < 6; i++ {
		_, _ = ApplyUnlock(dir, "v1.bad.bad", device, user, now)
	}
	fresh := signToken(t, private, tokenClaims("ep_test", "user@example.com", "S-1-5-21-1", "nonce-4", 2_000_000_000))
	if _, err := ApplyUnlock(dir, fresh, device, user, now); err == nil {
		t.Fatal("lockout did not hold")
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	kept := KeepLocalGrants(loaded, now)
	if len(kept) != 1 || kept[0].Token == "" {
		t.Fatalf("kept %#v", kept)
	}
	loaded.SigningKey = base64.StdEncoding.EncodeToString(otherKey(t))
	if len(KeepLocalGrants(loaded, now)) != 0 {
		t.Fatal("a replaced signing key still trusted the grant")
	}
	if _, err := os.Stat(filepath.Join(dir, "cache.key")); !os.IsNotExist(err) {
		t.Fatal("unlock wrote cache.key")
	}
}

func signToken(t *testing.T, private ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(private, body)
	return "v1." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func tokenClaims(endpoint, upn, sid, nonce string, exp int) map[string]any {
	return map[string]any{
		"v": 1, "endpointId": endpoint, "subjectUpn": upn, "subjectSid": sid,
		"vendorId": "1a2b", "productId": "1001", "serial": "OK-1", "className": "storage",
		"exp": exp, "nonce": nonce,
	}
}

func otherKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return public
}
