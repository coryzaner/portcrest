package unlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type BreakGlassClaims struct {
	Version    int    `json:"v"`
	Kind       string `json:"kind"`
	EndpointID string `json:"endpointId"`
	ExpiryUnix int64  `json:"exp"`
	Nonce      string `json:"nonce"`
	Reason     string `json:"reason"`
	Ticket     string `json:"ticket"`
}

func VerifyBreakGlass(publicKey []byte, token, endpointID string, now time.Time) (BreakGlassClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != "v2" {
		return BreakGlassClaims{}, fmt.Errorf("that code is not complete")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return BreakGlassClaims{}, fmt.Errorf("that code is not complete")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return BreakGlassClaims{}, fmt.Errorf("that code is not complete")
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return BreakGlassClaims{}, fmt.Errorf("that code does not match this computer")
	}
	var claims BreakGlassClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return BreakGlassClaims{}, fmt.Errorf("that code is not complete")
	}
	if claims.Version != 2 || claims.Kind != "break-glass" || claims.Nonce == "" || claims.EndpointID == "" {
		return BreakGlassClaims{}, fmt.Errorf("that code is not complete")
	}
	if claims.EndpointID != endpointID {
		return BreakGlassClaims{}, fmt.Errorf("that code does not match this computer")
	}
	if claims.ExpiryUnix == 0 || now.Unix() > claims.ExpiryUnix {
		return BreakGlassClaims{}, fmt.Errorf("that code has expired")
	}
	return claims, nil
}
