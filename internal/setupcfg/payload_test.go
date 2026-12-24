package setupcfg

import (
	"bytes"
	"testing"
	"time"
)

func TestStampAndParseRoundTrip(t *testing.T) {
	base := []byte("MZ-fake-pe")
	stamped, err := Stamp(base, Payload{
		Token:     "usbc_enroll_testtoken",
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		Gateway:   "https://gw.example:8444",
		Console:   "https://console.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(stamped, base) {
		t.Fatal("base binary was rewritten")
	}
	got, ok := Parse(stamped)
	if !ok || got.Token != "usbc_enroll_testtoken" || got.Gateway != "https://gw.example:8444" {
		t.Fatalf("parsed %#v ok=%v", got, ok)
	}
	if _, ok := Parse(base); ok {
		t.Fatal("clean binary reported a payload")
	}
}

func TestStampRejectsPrivateKeyMaterial(t *testing.T) {
	if _, err := Stamp([]byte("MZ"), Payload{Token: "-----BEGIN PRIVATE KEY-----"}); err == nil {
		t.Fatal("private key was embedded")
	}
}

func TestExpired(t *testing.T) {
	payload := Payload{Token: "tok", ExpiresAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}
	if !payload.Expired(time.Now()) {
		t.Fatal("expired token was treated as live")
	}
}
