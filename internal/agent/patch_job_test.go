package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"usbcontrol.dev/agent/internal/client"
)

func signedPatchJob(t *testing.T, private ed25519.PrivateKey, public ed25519.PublicKey, payload map[string]any) client.PatchJob {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return client.PatchJob{
		JobID:      payload["jobId"].(string),
		Signed:     string(raw),
		Signature:  base64.StdEncoding.EncodeToString(ed25519.Sign(private, raw)),
		SigningKey: base64.StdEncoding.EncodeToString(public),
	}
}

func TestVerifySignedPatchJobRejectsUnsignedTamperedAndWrongEndpoint(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"jobId": "pjob_1", "kind": "patch", "mode": "winget", "endpointId": "ep_lab_win",
		"tenantId": "ten_lab", "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}
	good := signedPatchJob(t, private, public, payload)
	job, err := VerifySignedPatchJob(good, public, "ep_lab_win", time.Now().UTC())
	if err != nil || job.JobID != "pjob_1" {
		t.Fatalf("valid job rejected: %v %#v", err, job)
	}

	unsigned := client.PatchJob{JobID: "pjob_1", Kind: "patch", Mode: "winget"}
	if _, err := VerifySignedPatchJob(unsigned, public, "ep_lab_win", time.Now().UTC()); err == nil {
		t.Fatal("unsigned job must be rejected")
	}

	tampered := good
	tampered.Signed = `{"jobId":"pjob_1","kind":"patch","mode":"wua","endpointId":"ep_lab_win"}`
	if _, err := VerifySignedPatchJob(tampered, public, "ep_lab_win", time.Now().UTC()); err == nil {
		t.Fatal("tampered job must be rejected")
	}

	wrong := signedPatchJob(t, private, public, map[string]any{
		"jobId": "pjob_1", "kind": "patch", "mode": "winget", "endpointId": "ep_other",
		"expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	if _, err := VerifySignedPatchJob(wrong, public, "ep_lab_win", time.Now().UTC()); err == nil {
		t.Fatal("wrong-endpoint job must be rejected")
	}
}
