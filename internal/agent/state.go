package agent

import (
	"encoding/json"
	"os"
	"path/filepath"

	"usbcontrol.dev/agent/internal/policy"
)

type State struct {
	Server                  string          `json:"server"`
	Token                   string          `json:"token"`
	EndpointID              string          `json:"endpointId"`
	UnlockKey               string          `json:"unlockKey,omitempty"`
	SigningKey              string          `json:"signingKey,omitempty"`
	CertPEM                 string          `json:"certPem"`
	KeyPEM                  string          `json:"keyPem"`
	CAPEM                   string          `json:"caPem"`
	CAFile                  string          `json:"caFile"`
	SystemRoots             bool            `json:"systemRoots"`
	Policy                  policy.Document `json:"policy"`
	Grants                  []policy.Grant  `json:"grants"`
	LocalGrants             []policy.Grant  `json:"localGrants"`
	Keyboard                string          `json:"keyboard,omitempty"`
	AppliedPolicyVersion    int             `json:"appliedPolicyVersion,omitempty"`
	AppliedPolicyHash       string          `json:"appliedPolicyHash,omitempty"`
	AppliedPolicyID         string          `json:"appliedPolicyId,omitempty"`
	AppliedPolicyName       string          `json:"appliedPolicyName,omitempty"`
	LastSyncAt              string          `json:"lastSyncAt,omitempty"`
	LastSyncError           string          `json:"lastSyncError,omitempty"`
	AppliedSyncGeneration   int             `json:"appliedSyncGeneration,omitempty"`
	AppliedSignatureSHA256  string          `json:"appliedSignatureSha256,omitempty"`
	AppliedSignatureVersion string          `json:"appliedSignatureVersion,omitempty"`
	AppliedYaraSHA256       string          `json:"appliedYaraSha256,omitempty"`
	AppliedYaraVersion      string          `json:"appliedYaraVersion,omitempty"`
	UsedNonces              []string        `json:"usedNonces,omitempty"`
	FailCount               int             `json:"failCount"`
	FailWindow              int64           `json:"failWindow"`
	BreakGlassUntil         string          `json:"breakGlassUntil,omitempty"`
	UsedBreakGlass          []string        `json:"usedBreakGlass,omitempty"`
	PendingBreakGlass       []string        `json:"pendingBreakGlass,omitempty"`
	UninstallPINHash        string          `json:"uninstallPinHash,omitempty"`
	DevicePublicKey         string          `json:"devicePublicKey,omitempty"`
	EndpointGroupIDs        []string        `json:"endpointGroupIds,omitempty"`
	EndpointIPAddresses     []string        `json:"endpointIpAddresses,omitempty"`
	EndpointTags            []string        `json:"endpointTags,omitempty"`
}

func Load(dir string) (State, error) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return loadUnlocked(dir)
}

func loadUnlocked(dir string) (State, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return State{}, err
	}
	plain, err := openSecret(raw)
	if err != nil {
		return State{}, err
	}
	var state State
	err = json.Unmarshal(plain, &state)
	return state, err
}

func Save(dir string, state State) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	sealed, err := sealSecret(raw)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "state.json")
	if err := WriteAtomic(path, sealed, 0o600); err != nil {
		return err
	}
	if err := protectPath(dir); err != nil {
		return err
	}
	return protectPath(path)
}
