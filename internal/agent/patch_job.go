package agent

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/patch"
)

func VerifySignedPatchJob(item client.PatchJob, pinned []byte, endpointID string, now time.Time) (patch.Job, error) {
	if strings.TrimSpace(item.Signed) == "" || strings.TrimSpace(item.Signature) == "" {
		return patch.Job{}, fmt.Errorf("unsigned patch jobs are rejected")
	}
	if len(pinned) != ed25519.PublicKeySize {
		return patch.Job{}, fmt.Errorf("the console signing key is not pinned")
	}
	if item.SigningKey != "" {
		offered, err := base64.StdEncoding.DecodeString(item.SigningKey)
		if err != nil || len(offered) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(pinned, offered) != 1 {
			return patch.Job{}, fmt.Errorf("patch job signing key does not match the pinned key")
		}
	}
	signature, err := base64.StdEncoding.DecodeString(item.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return patch.Job{}, fmt.Errorf("patch job signature was rejected")
	}
	if !ed25519.Verify(ed25519.PublicKey(pinned), []byte(item.Signed), signature) {
		return patch.Job{}, fmt.Errorf("patch job signature was rejected")
	}
	var job patch.Job
	if err := json.Unmarshal([]byte(item.Signed), &job); err != nil {
		return patch.Job{}, fmt.Errorf("signed patch job payload was rejected")
	}
	if job.JobID == "" || job.EndpointID == "" {
		return patch.Job{}, fmt.Errorf("signed patch job is missing job or endpoint binding")
	}
	if job.EndpointID != endpointID {
		return patch.Job{}, fmt.Errorf("patch job was signed for a different endpoint")
	}
	if item.JobID != "" && item.JobID != job.JobID {
		return patch.Job{}, fmt.Errorf("patch job id does not match the signed payload")
	}
	if job.ExpiresAt != "" {
		expires, err := time.Parse(time.RFC3339, job.ExpiresAt)
		if err != nil || !now.Before(expires) {
			return patch.Job{}, fmt.Errorf("patch job has expired")
		}
	}
	return job, nil
}
