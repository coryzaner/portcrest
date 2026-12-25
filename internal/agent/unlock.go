package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/unlock"
)

var randRead = rand.Read

const (
	unlockFailures = 5
	unlockWindow   = 10 * time.Minute
	nonceLimit     = 128
)

func ApplyUnlock(dir, token string, device policy.Device, user policy.AccessUser, now time.Time) (string, error) {
	state, err := Load(dir)
	if err != nil {
		return "", err
	}
	if state.FailWindow < now.Add(-unlockWindow).Unix() {
		state.FailCount = 0
		state.FailWindow = now.Unix()
	}
	if state.FailCount >= unlockFailures {
		return "", fmt.Errorf("too many unlock attempts")
	}
	pub, err := base64.StdEncoding.DecodeString(state.SigningKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("this computer has no trusted signing key")
	}
	fail := func() (string, error) {
		state.FailCount++
		if state.FailWindow == 0 {
			state.FailWindow = now.Unix()
		}
		_ = Save(dir, state)
		return "", fmt.Errorf("that code was not accepted")
	}
	claims, err := unlock.Verify(pub, token, now)
	if err != nil || !claims.Matches(state.EndpointID, device.VendorID, device.ProductID, device.Serial, device.Class, "", "") || !claims.MatchesUser(user.UPN, user.SID) {
		return fail()
	}
	if nonceSeen(state, claims.Nonce) {
		return fail()
	}
	until := time.Unix(int64(claims.ExpiryUnix), 0).UTC().Format(time.RFC3339)
	grant := policy.Grant{
		ID: randomGrantID(), VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class,
		ExpiresAt: until, SubjectUPN: claims.SubjectUPN, SubjectSID: claims.SubjectSID, Access: "write", Token: token,
	}
	state.LocalGrants = append(KeepLocalGrants(state, now), grant)
	state.UsedNonces = append(state.UsedNonces, claims.Nonce)
	if len(state.UsedNonces) > nonceLimit {
		state.UsedNonces = state.UsedNonces[len(state.UsedNonces)-nonceLimit:]
	}
	state.FailCount = 0
	if err := Save(dir, state); err != nil {
		return "", err
	}
	return until, nil
}

func KeepLocalGrants(state State, now time.Time) []policy.Grant {
	pub, err := base64.StdEncoding.DecodeString(state.SigningKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil
	}
	var kept []policy.Grant
	for _, grant := range state.LocalGrants {
		if grant.BreakGlass || grant.ID == "break-glass" {
			until, parseErr := time.Parse(time.RFC3339, grant.ExpiresAt)
			if parseErr == nil && until.After(now) {
				kept = append(kept, grant)
			}
			continue
		}
		if grant.Token == "" {
			continue
		}
		claims, err := unlock.Verify(pub, grant.Token, now)
		if err != nil || claims.EndpointID != state.EndpointID {
			continue
		}
		if !claims.Matches(state.EndpointID, grant.VendorID, grant.ProductID, grant.Serial, grant.Class, "", "") {
			continue
		}
		kept = append(kept, grant)
	}
	return kept
}

func nonceSeen(state State, nonce string) bool {
	for _, item := range state.UsedNonces {
		if item == nonce {
			return true
		}
	}
	for _, grant := range state.LocalGrants {
		claims, err := unlock.Verify(mustKey(state.SigningKey), grant.Token, time.Unix(0, 0))
		if err == nil && claims.Nonce == nonce {
			return true
		}
	}
	return false
}

func mustKey(encoded string) []byte {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}

func randomGrantID() string {
	buf := make([]byte, 8)
	_, _ = randRead(buf)
	return fmt.Sprintf("local_%x", buf)
}
