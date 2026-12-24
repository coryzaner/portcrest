package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

type fakeSource struct {
	bundle     client.PolicyBundle
	err        error
	heartbeats int
}

func (f *fakeSource) PolicyFor([]client.ConsoleSession, []byte) (client.PolicyBundle, error) {
	return f.bundle, f.err
}

func (f *fakeSource) Heartbeat(string, string, []string, bool, *client.AppliedPolicy) error {
	f.heartbeats++
	return nil
}

func (f *fakeSource) Events([]client.Event) ([]string, error) {
	return nil, nil
}

type recordEnforcer struct {
	applied int
}

func (r *recordEnforcer) Scan() ([]platform.Observed, error) { return nil, nil }
func (r *recordEnforcer) Apply(policy.Document, []policy.Grant, []platform.Observed) error {
	r.applied++
	return nil
}
func (r *recordEnforcer) Watch(context.Context, chan<- struct{}) error { return nil }

func TestSyncOfflineKeepsTheSignedCache(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"policy":{"channels":{"adb":"block"}},"policyHash":"abc","policyId":"pol","version":4}`
	if err := SealCache(dir, body, ed25519.Sign(private, []byte(body))); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	state := State{EndpointID: "ep", SigningKey: base64.StdEncoding.EncodeToString(public), Server: "http://127.0.0.1:1"}
	if err := Save(dir, state); err != nil {
		t.Fatal(err)
	}
	source := &fakeSource{err: os.ErrDeadlineExceeded}
	resp := pullAndApply(dir, &state, source, nil)
	if resp.OK || resp.SyncStatus != "Offline — Using Cached Policy" {
		t.Fatalf("%#v", resp)
	}
	if resp.PolicyVersion != 4 || resp.Error == "" {
		t.Fatalf("%#v", resp)
	}
	if !bytes.Contains([]byte(resp.Error), []byte("continuing to enforce cached signed policy")) {
		t.Fatal(resp.Error)
	}
	if !bytes.Contains([]byte(resp.Error), []byte("version 4")) {
		t.Fatal(resp.Error)
	}
	after, err := os.ReadFile(filepath.Join(dir, "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("offline sync rewrote the cached policy")
	}
	if source.heartbeats != 0 {
		t.Fatal("offline sync reported a heartbeat")
	}
	opened, ok := OpenCache(dir, public)
	if !ok || opened.Version != 4 || opened.Policy.Channels.ADB != "block" {
		t.Fatalf("cache weakened %#v %v", opened, ok)
	}
}

func TestSyncRejectsAnUnsignedReplacement(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"policy":{"channels":{"adb":"block"}},"policyId":"pol","version":2}`
	if err := SealCache(dir, body, ed25519.Sign(private, []byte(body))); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "cache.json"))
	state := State{EndpointID: "ep", SigningKey: base64.StdEncoding.EncodeToString(public)}
	otherPublic, _, _ := ed25519.GenerateKey(nil)
	source := &fakeSource{bundle: client.PolicyBundle{Signed: `{"version":9}`, Signature: []byte("nope"), SigningKey: otherPublic}}
	resp := pullAndApply(dir, &state, source, nil)
	if resp.OK {
		t.Fatal("unsigned policy was accepted")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "cache.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("rejected sync replaced the cache")
	}
}

func TestSyncAppliesAVerifiedSnapshot(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"policy":{"channels":{"adb":"allow"}},"policyHash":"feed","policyId":"pol","syncGeneration":3,"version":7}`
	signature := ed25519.Sign(private, []byte(body))
	state := State{EndpointID: "ep", SigningKey: base64.StdEncoding.EncodeToString(public)}
	if err := Save(dir, state); err != nil {
		t.Fatal(err)
	}
	source := &fakeSource{bundle: client.PolicyBundle{
		Signed: body, Signature: signature, SigningKey: public,
		Policy: policy.Document{Channels: policy.Channels{ADB: "allow"}},
	}}
	enforcer := &recordEnforcer{}
	resp := pullAndApply(dir, &state, source, enforcer)
	if !resp.OK || resp.PolicyVersion != 7 || resp.PolicyHash != "feed" || enforcer.applied != 1 {
		t.Fatalf("%#v applied %d", resp, enforcer.applied)
	}
	if source.heartbeats != 1 || state.AppliedPolicyHash != "feed" || state.AppliedSyncGeneration != 3 {
		t.Fatalf("state %#v heartbeats %d", state, source.heartbeats)
	}
	info, err := os.Stat(filepath.Join(dir, "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	opened, ok := OpenCache(dir, public)
	if !ok || opened.Version != 7 || opened.PolicyHash != "feed" {
		t.Fatalf("%#v %v", opened, ok)
	}
	again := LocalHandler(dir)(ipc.Peer{OK: true, PID: 1}, ipc.Request{Op: "sync"})
	if again.OK {
		t.Fatal("handler reached a server that is not configured")
	}
	if again.SyncStatus != "Offline — Using Cached Policy" || again.PolicyVersion != 7 {
		t.Fatalf("%#v", again)
	}
	kept, _ := os.ReadFile(filepath.Join(dir, "cache.json"))
	opened, ok = OpenCache(dir, public)
	if !ok || opened.Policy.Channels.ADB != "allow" || len(kept) == 0 {
		t.Fatal("handler sync cleared the cache")
	}
}
