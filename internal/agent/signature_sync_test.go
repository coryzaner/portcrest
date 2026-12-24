package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/scan"
)

type signatureSource struct {
	fakeSource
	body  []byte
	path  string
	calls int
}

func (s *signatureSource) Download(path string) ([]byte, error) {
	s.calls++
	s.path = path
	return s.body, nil
}

func TestAgentSyncsServerSignatureOverMTLSPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	body := []byte("ClamAV-VDB:mtls\n")
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	source := &signatureSource{body: body}
	state := &State{}
	notice := &client.SignatureNotice{
		ID: "sig_mtls", Engine: "clamav", Version: "daily-9", SHA256: hexSum,
		PublishedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		SizeBytes:   int64(len(body)), Path: "/api/v1/agent/signatures/sig_mtls",
	}
	if err := syncBundleSignatures(filepath.Join(dir, "state"), client.PolicyBundle{Signatures: notice}, source, state); err != nil {
		t.Fatal(err)
	}
	if source.calls != 1 || source.path != "/api/v1/agent/signatures/sig_mtls" {
		t.Fatalf("download calls %d path %s", source.calls, source.path)
	}
	if state.AppliedSignatureSHA256 != hexSum || state.AppliedSignatureVersion != "daily-9" {
		t.Fatalf("state %#v", state)
	}
	if _, ok := scan.VerifiedEngine(dir, "clamav"); !ok {
		t.Fatal("bundle was not stored")
	}

	source.body = []byte("other")
	notice.SHA256 = hex.EncodeToString(bytesRepeat(7))
	notice.Version = "daily-10"
	notice.SizeBytes = int64(len(source.body))
	notice.Path = "/api/v1/agent/signatures/sig_bad"
	if err := syncBundleSignatures(filepath.Join(dir, "state"), client.PolicyBundle{Signatures: notice}, source, state); err == nil || err.Error() != "signature checksum does not match" {
		t.Fatalf("err %v", err)
	}
	kept, ok := scan.VerifiedEngine(dir, "clamav")
	if !ok || kept.SHA256 != hexSum {
		t.Fatalf("bad download replaced signatures: %#v", kept)
	}
}

func TestBothEnginesReportSeparateHashes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USBC_SIGNATURE_DIR", dir)
	clamBody := []byte("clam-sync")
	yaraBody := []byte("yara-sync")
	clamSum := sha256.Sum256(clamBody)
	yaraSum := sha256.Sum256(yaraBody)
	source := &signatureSource{}
	state := &State{}
	published := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	source.body = clamBody
	clam := &client.SignatureNotice{ID: "sig_clam", Engine: "clamav", Version: "daily-1", SHA256: hex.EncodeToString(clamSum[:]), PublishedAt: published, SizeBytes: int64(len(clamBody)), Path: "/api/v1/agent/signatures/sig_clam"}
	if err := syncBundleSignatures(dir, client.PolicyBundle{Signatures: clam}, source, state); err != nil {
		t.Fatal(err)
	}
	source.body = yaraBody
	yara := &client.SignatureNotice{ID: "sig_yara", Engine: "yara", Version: "rules-1", SHA256: hex.EncodeToString(yaraSum[:]), PublishedAt: published, SizeBytes: int64(len(yaraBody)), Path: "/api/v1/agent/signatures/sig_yara"}
	if err := syncBundleSignatures(dir, client.PolicyBundle{YaraSignatures: yara}, source, state); err != nil {
		t.Fatal(err)
	}
	if state.AppliedSignatureSHA256 != hex.EncodeToString(clamSum[:]) || state.AppliedYaraSHA256 != hex.EncodeToString(yaraSum[:]) {
		t.Fatalf("state %#v", state)
	}
	clamLocal, ok := scan.VerifiedEngine(dir, "clamav")
	yaraLocal, yaraOK := scan.VerifiedEngine(dir, "yara")
	if !ok || !yaraOK || clamLocal.SHA256 == yaraLocal.SHA256 {
		t.Fatalf("stored %#v %#v", clamLocal, yaraLocal)
	}
}

func TestSignatureSyncErrorIsSurfaced(t *testing.T) {
	err := reportSignatureSync(errors.New("signature checksum does not match"))
	if err == nil || err.Error() != "signature sync: signature checksum does not match" {
		t.Fatalf("err %v", err)
	}
}

func bytesRepeat(fill byte) []byte {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = fill
	}
	return raw
}
