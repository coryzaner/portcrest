package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"usbcontrol.dev/agent/internal/policy"
)

type Cache struct {
	Version        int                 `json:"version"`
	PolicyID       string              `json:"policyId"`
	PolicyName     string              `json:"policyName,omitempty"`
	PolicyHash     string              `json:"policyHash"`
	SyncGeneration int                 `json:"syncGeneration"`
	Policy         policy.Document     `json:"policy"`
	Grants         []policy.Grant      `json:"grants"`
	Subjects       []policy.AccessUser `json:"subjects"`
	Compliance     string              `json:"compliance"`
	// CachedAt is when this process sealed the snapshot. It is not part of the signed body.
	CachedAt string `json:"cachedAt,omitempty"`
}

func SealCache(dir, signed string, signature []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, "cache.key"))
	payload, err := json.Marshal(struct {
		Body      string `json:"body"`
		Signature string `json:"signature"`
		CachedAt  string `json:"cachedAt"`
	}{Body: signed, Signature: base64.StdEncoding.EncodeToString(signature), CachedAt: time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "cache.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		return err
	}
	if err := protectPath(dir); err != nil {
		return err
	}
	return protectPath(path)
}

func OpenCache(dir string, publicKey []byte) (Cache, bool) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Cache{}, false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cache.json"))
	if err != nil {
		return Cache{}, false
	}
	var sealed struct {
		Body      string `json:"body"`
		Signature string `json:"signature"`
		CachedAt  string `json:"cachedAt"`
	}
	if json.Unmarshal(raw, &sealed) != nil || sealed.Body == "" || sealed.Signature == "" {
		return Cache{}, false
	}
	signature, err := base64.StdEncoding.DecodeString(sealed.Signature)
	if err != nil || !ed25519.Verify(publicKey, []byte(sealed.Body), signature) {
		return Cache{}, false
	}
	var cache Cache
	if json.Unmarshal([]byte(sealed.Body), &cache) != nil {
		return Cache{}, false
	}
	cache.CachedAt = sealed.CachedAt
	if cache.CachedAt == "" {
		if info, err := os.Stat(filepath.Join(dir, "cache.json")); err == nil {
			cache.CachedAt = info.ModTime().UTC().Format(time.RFC3339)
		}
	}
	return cache, true
}
