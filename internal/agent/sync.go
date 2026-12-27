package agent

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/scan"
)

type policySource interface {
	PolicyFor(sessions []client.ConsoleSession, pinned []byte) (client.PolicyBundle, error)
	Heartbeat(version, entraDeviceID string, adGroups []string, reportGroups bool, applied *client.AppliedPolicy) error
	Events(events []client.Event) ([]string, error)
}

func localSync(dir string, enforcer platform.Enforcer) ipc.Response {
	state, err := Load(dir)
	if err != nil || state.EndpointID == "" {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	return pullAndApply(dir, &state, clientFrom(dir, state), enforcer)
}

func pullAndApply(dir string, state *State, source policySource, enforcer platform.Enforcer) ipc.Response {
	pinned := decodeKey(state.SigningKey)
	bundle, err := source.PolicyFor(consoleSessions(platform.ReadSessions()), pinned)
	if err != nil {
		state.LastSyncError = err.Error()
		_ = Save(dir, *state)
		return offlineCacheReport(dir, pinned)
	}
	if err := verifyBundle(bundle, pinned); err != nil {
		return ipc.Response{OK: false, Error: "The policy signature was rejected. The cached signed policy was left in place."}
	}
	if err := SealCache(dir, bundle.Signed, bundle.Signature); err != nil {
		return ipc.Response{OK: false, Error: "The signed policy was received but could not be stored."}
	}
	if err := syncBundleSignatures(dir, bundle, source, state); err != nil {
		return ipc.Response{OK: false, EndpointID: state.EndpointID, Error: err.Error()}
	}
	state.Policy = bundle.Policy
	state.Grants = append([]policy.Grant{}, bundle.Grants...)
	if bundle.UninstallPINHash != "" {
		state.UninstallPINHash = bundle.UninstallPINHash
	}
	if len(bundle.EndpointGroupIDs) > 0 {
		state.EndpointGroupIDs = append([]string{}, bundle.EndpointGroupIDs...)
	}
	state.EndpointIPAddresses = append([]string{}, bundle.EndpointContext.IPAddresses...)
	state.EndpointTags = append([]string{}, bundle.EndpointContext.Tags...)
	if state.SigningKey == "" && len(bundle.SigningKey) == ed25519.PublicKeySize {
		state.SigningKey = base64.StdEncoding.EncodeToString(bundle.SigningKey)
	}
	version, hash, generation := signedMeta(bundle.Signed)
	state.AppliedPolicyVersion = version
	state.AppliedPolicyHash = hash
	state.AppliedSyncGeneration = generation
	state.AppliedPolicyID = bundle.PolicyID
	state.AppliedPolicyName = bundle.PolicyName
	state.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
	state.LastSyncError = ""
	ApplyAccessRequests(dir, bundle.AccessRequests)
	flushQueuedRequests(dir, clientFrom(dir, *state))
	if err := Save(dir, *state); err != nil {
		return ipc.Response{OK: false, Error: "The signed policy was stored but local state could not be saved."}
	}
	if enforcer != nil {
		if err := applyBundle(enforcer, bundle, state); err != nil {
			return ipc.Response{OK: false, EndpointID: state.EndpointID, PolicyVersion: version, PolicyHash: hash, Error: err.Error()}
		}
	}
	flushSpool(OpenSpool(dir), source)
	applied := appliedFrom(*state)
	update := LoadUpdateStatus(dir)
	if applied == nil {
		applied = &client.AppliedPolicy{}
	}
	applied.TrayVersion = update.TrayVersion
	applied.UpdateStatus = update.Status
	applied.UpdateError = update.Error
	_ = source.Heartbeat(brand.Load().Version, "", nil, false, applied)
	if bundle.Update != nil {
		if downloader, ok := source.(updateDownloader); ok {
			MaybeApplyUpdate(dir, state, downloader, bundle.Update)
		}
	}
	update = LoadUpdateStatus(dir)
	return ipc.Response{
		OK: true, EndpointID: state.EndpointID, PolicyVersion: version, PolicyHash: hash,
		Detail: fmt.Sprintf("Policy applied. Version %d.", version), SyncStatus: "Synced",
		LastSyncAt: state.LastSyncAt, PolicyID: state.AppliedPolicyID, PolicyName: state.AppliedPolicyName,
		AgentVersion: update.AgentVersion, TrayVersion: update.TrayVersion, TargetVersion: update.TargetVersion,
		UpdateStatus: UpdateStatusLabel(update.AgentVersion, update.TargetVersion, update.Status, update.Error),
	}
}

func verifyBundle(bundle client.PolicyBundle, pinned []byte) error {
	if bundle.Signed == "" || len(bundle.SigningKey) != ed25519.PublicKeySize || len(bundle.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("policy signature was rejected")
	}
	if len(pinned) > 0 && subtle.ConstantTimeCompare(pinned, bundle.SigningKey) != 1 {
		return fmt.Errorf("policy signing key does not match the pinned key")
	}
	if !ed25519.Verify(ed25519.PublicKey(bundle.SigningKey), []byte(bundle.Signed), bundle.Signature) {
		return fmt.Errorf("policy signature was rejected")
	}
	return nil
}

func syncBundleSignatures(dir string, bundle client.PolicyBundle, source policySource, state *State) error {
	scan.SetActiveSignatureDir(scan.ResolveSignatureDir(dir))
	notices := []*client.SignatureNotice{bundle.Signatures, bundle.YaraSignatures}
	downloader, ok := source.(interface {
		Download(string) ([]byte, error)
	})
	for _, notice := range notices {
		if notice == nil || notice.Path == "" || notice.SHA256 == "" {
			continue
		}
		if !ok {
			return fmt.Errorf("the signature bundle could not be downloaded")
		}
		local, err := scan.SyncAdvertised(scan.SignatureDirectory(), scan.Advertised{
			ID: notice.ID, Engine: notice.Engine, Version: notice.Version, SHA256: notice.SHA256,
			PublishedAt: notice.PublishedAt, SizeBytes: notice.SizeBytes, Path: notice.Path,
		}, downloader.Download)
		if err != nil {
			return err
		}
		if notice.Engine == "yara" {
			state.AppliedYaraSHA256 = local.SHA256
			state.AppliedYaraVersion = local.Version
			continue
		}
		state.AppliedSignatureSHA256 = local.SHA256
		state.AppliedSignatureVersion = local.Version
	}
	return nil
}

func applyBundle(enforcer platform.Enforcer, bundle client.PolicyBundle, state *State) error {
	host, _ := os.Hostname()
	local := platform.ReadSessions()
	subjects := platform.BindSubjects(local, bundle.Subjects)
	prepare(enforcer, subjects, state.EndpointID, host, state.Keyboard, bundle.Compliance, bundle.Policy.Scan)
	prepareGroups(enforcer, state.EndpointGroupIDs)
	devices, err := enforcer.Scan()
	if err != nil {
		return err
	}
	grants := append([]policy.Grant{}, bundle.Grants...)
	grants = append(grants, state.LocalGrants...)
	return enforcer.Apply(bundle.Policy, grants, devices)
}

func offlineCacheReport(dir string, pinned []byte) ipc.Response {
	cached, ok := OpenCache(dir, pinned)
	if !ok {
		return ipc.Response{OK: false, Error: "The server is unreachable and this computer has no cached signed policy."}
	}
	when := cached.CachedAt
	if when == "" {
		when = "an unknown time"
	}
	name := cached.PolicyID
	if name == "" {
		name = "policy"
	}
	return ipc.Response{
		OK: false, PolicyVersion: cached.Version, PolicyHash: cached.PolicyHash, CachedAt: when,
		SyncStatus: "Offline — Using Cached Policy",
		Error:      fmt.Sprintf("Offline — continuing to enforce cached signed policy %s version %d, cached %s.", name, cached.Version, when),
	}
}

func signedMeta(signed string) (int, string, int) {
	var meta struct {
		Version        int    `json:"version"`
		PolicyHash     string `json:"policyHash"`
		SyncGeneration int    `json:"syncGeneration"`
	}
	_ = json.Unmarshal([]byte(signed), &meta)
	return meta.Version, meta.PolicyHash, meta.SyncGeneration
}
