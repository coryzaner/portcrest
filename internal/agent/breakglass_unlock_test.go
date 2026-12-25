package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/unlock"
)

func TestBreakGlassUnlocksBlockedStorageUntilExpiry(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, State{EndpointID: "ep_lab", SigningKey: base64.StdEncoding.EncodeToString(public)}); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0).UTC()
	token := signBreakGlass(t, private, unlock.BreakGlassClaims{
		Version: 2, Kind: "break-glass", EndpointID: "ep_lab", ExpiryUnix: now.Add(15 * time.Minute).Unix(),
		Nonce: "bg-nonce-1", Reason: "lost network", Ticket: "INC-100",
	})
	doc := policy.Document{Storage: policy.StoragePolicy{DefaultAccess: "block"}}
	user := policy.AccessUser{UPN: "alex@example.com", SID: "S-1-5-21-1"}
	device := policy.AccessDevice{VendorID: "0781", ProductID: "5581", Serial: "LAB-1"}
	computer := policy.AccessComputer{EndpointID: "ep_lab", Hostname: "lab-win11"}
	blocked := policy.DecideStorage(doc, &user, device, computer, nil, now)
	if blocked.Access != policy.LevelBlock {
		t.Fatalf("expected blocked storage, got %#v", blocked)
	}
	until, err := ApplyBreakGlass(dir, token, now)
	if err != nil || until == "" {
		t.Fatal(err)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	grants := KeepLocalGrants(state, now)
	if BreakGlassActive(state, now) {
		grants = append(grants, BreakGlassGrant(state.BreakGlassUntil, token))
	}
	allowed := policy.DecideStorage(doc, &user, device, computer, grants, now)
	if allowed.Access != policy.LevelWrite {
		t.Fatalf("break-glass did not unlock storage: %#v", allowed)
	}
	expired := now.Add(16 * time.Minute)
	later := KeepLocalGrants(state, expired)
	if BreakGlassActive(state, expired) {
		later = append(later, BreakGlassGrant(state.BreakGlassUntil, token))
	}
	closed := policy.DecideStorage(doc, &user, device, computer, later, expired)
	if closed.Access != policy.LevelBlock {
		t.Fatalf("expired break-glass still allowed storage: %#v", closed)
	}
}

func signBreakGlass(t *testing.T, private ed25519.PrivateKey, claims unlock.BreakGlassClaims) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(private, body)
	return "v2." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig)
}
