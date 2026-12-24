package unlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyRejectsTamperExpiryAndWrongDevice(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"className":"storage","endpointId":"ep_test","exp":2000000000,"nonce":"nonce-1","productId":"1001","serial":"OK-1","subjectSid":"S-1-5-21-1","subjectUpn":"user@example.com","v":1,"vendorId":"1a2b"}`)
	token := "v1." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, body))
	now := time.Unix(1_900_000_000, 0)
	claims, err := Verify(public, token, now)
	if err != nil {
		t.Fatal(err)
	}
	if !claims.Matches("ep_test", "1a2b", "1001", "OK-1", "storage", "user@example.com", "S-1-5-21-1") || !claims.MatchesUser("user@example.com", "") {
		t.Fatalf("%#v", claims)
	}
	if _, err := Verify(public, token[:len(token)-3]+"aaa", now); err == nil {
		t.Fatal("tampered token was accepted")
	}
	if _, err := Verify(public, token, time.Unix(2_000_000_001, 0)); err == nil {
		t.Fatal("expired token was accepted")
	}
	if claims.Matches("ep_other", "1a2b", "1001", "OK-1", "storage", "", "") {
		t.Fatal("wrong computer matched")
	}
}

func TestFrozenTokenMatchesTheServer(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "unlock-ed25519.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PublicKey string `json:"publicKey"`
		Token     string `json:"token"`
		Expiry    int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(vector.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := Verify(public, vector.Token, time.Unix(vector.Expiry-10, 0))
	if err != nil {
		t.Fatal(err)
	}
	if claims.EndpointID != "ep_test" || claims.Nonce != "nonce-1" || claims.SubjectUPN != "user@example.com" {
		t.Fatalf("%#v", claims)
	}
	if _, err := Verify(public, vector.Token, time.Unix(vector.Expiry+5, 0)); err == nil {
		t.Fatal("expired frozen token was accepted")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Verify(other, vector.Token, time.Unix(vector.Expiry-10, 0)); err == nil {
		t.Fatal("another key accepted the frozen token")
	}
}
