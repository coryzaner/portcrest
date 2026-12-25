package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type DeviceKey struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

func LoadOrCreateDeviceKey(dir string) (DeviceKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return DeviceKey{}, err
	}
	path := filepath.Join(dir, "device.key")
	if raw, err := os.ReadFile(path); err == nil {
		plain, err := openDeviceSecret(raw)
		if err != nil {
			return DeviceKey{}, err
		}
		if len(plain) != ed25519.PrivateKeySize {
			return DeviceKey{}, fmt.Errorf("the device key is not valid")
		}
		priv := ed25519.PrivateKey(plain)
		return DeviceKey{Public: priv.Public().(ed25519.PublicKey), Private: priv}, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return DeviceKey{}, err
	}
	sealed, err := sealDeviceSecret(priv)
	if err != nil {
		return DeviceKey{}, err
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return DeviceKey{}, err
	}
	_ = protectDevicePath(path)
	return DeviceKey{Public: pub, Private: priv}, nil
}

func SignDeviceRequest(key DeviceKey, method, rawURL string, body []byte, endpointID string, now time.Time) (map[string]string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceBytes)
	timestamp := strconv.FormatInt(now.UnixMilli(), 10)
	sum := sha256.Sum256(body)
	payload := strings.Join([]string{
		strings.ToUpper(method),
		parsed.EscapedPath(),
		parsed.RawQuery,
		timestamp,
		nonce,
		hex.EncodeToString(sum[:]),
	}, "\n")
	signature := ed25519.Sign(key.Private, []byte(payload))
	return map[string]string{
		"X-PortCrest-Endpoint-Id": endpointID,
		"X-PortCrest-Timestamp":   timestamp,
		"X-PortCrest-Nonce":       nonce,
		"X-PortCrest-Signature":   base64.RawURLEncoding.EncodeToString(signature),
	}, nil
}

func PublicKeyString(key DeviceKey) string {
	return base64.StdEncoding.EncodeToString(key.Public)
}
