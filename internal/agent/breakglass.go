package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/unlock"
)

func ApplyBreakGlass(dir, token string, now time.Time) (string, error) {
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
	claims, err := unlock.VerifyBreakGlass(pub, token, state.EndpointID, now)
	if err != nil {
		return fail()
	}
	if nonceSeen(state, claims.Nonce) || breakGlassUsed(state, claims.Nonce) {
		return fail()
	}
	until := time.Unix(claims.ExpiryUnix, 0).UTC().Format(time.RFC3339)
	state.BreakGlassUntil = until
	state.LocalGrants = append(KeepLocalGrants(state, now), BreakGlassGrant(until, token))
	state.UsedBreakGlass = append(state.UsedBreakGlass, claims.Nonce)
	if len(state.UsedBreakGlass) > nonceLimit {
		state.UsedBreakGlass = state.UsedBreakGlass[len(state.UsedBreakGlass)-nonceLimit:]
	}
	state.PendingBreakGlass = append(state.PendingBreakGlass, token)
	state.FailCount = 0
	if err := Save(dir, state); err != nil {
		return "", err
	}
	return until, nil
}

func BreakGlassGrant(until, token string) policy.Grant {
	return policy.Grant{ID: "break-glass", Class: "storage", ExpiresAt: until, Access: "write", SubjectUPN: "*", BreakGlass: true, Token: token}
}

func BreakGlassActive(state State, now time.Time) bool {
	if state.BreakGlassUntil == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, state.BreakGlassUntil)
	return err == nil && until.After(now)
}

func breakGlassUsed(state State, nonce string) bool {
	for _, item := range state.UsedBreakGlass {
		if item == nonce {
			return true
		}
	}
	return false
}
