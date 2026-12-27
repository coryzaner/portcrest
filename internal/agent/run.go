package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/scan"
)

var lastCycleWarning string

// LastCycleWarning is the most recent non-fatal enforcement verification message.
func LastCycleWarning() string {
	return lastCycleWarning
}

type accessSetter interface {
	SetAccess(subjects []policy.AccessUser, endpointID, hostname, keyboard, compliance string, scan policy.ScanSettings)
}

type groupSetter interface {
	SetEndpointGroups(ids []string)
}

func RunOnce(dir string, enforcer platform.Enforcer) error {
	lastCycleWarning = ""
	scan.SetActiveSignatureDir(scan.ResolveSignatureDir(dir))
	_ = platform.LoadSeenDevices(seenDevicesPath(dir))
	defer func() { _ = platform.SaveSeenDevices(seenDevicesPath(dir)) }()
	detach := client.AttachSurface(dir)
	defer detach()
	var extra []platform.Event
	platform.AuditSink = func(event platform.Event) { extra = append(extra, event) }
	defer func() { platform.AuditSink = nil }()
	state, err := Load(dir)
	if err != nil {
		return err
	}
	state.LocalGrants = KeepLocalGrants(state, time.Now().UTC())
	if BreakGlassActive(state, time.Now().UTC()) {
		state.LocalGrants = append(state.LocalGrants, BreakGlassGrant(state.BreakGlassUntil, ""))
	}
	remote := clientFrom(dir, state)
	pinned := decodeKey(state.SigningKey)
	doc := policy.Document{}
	var grants []policy.Grant
	var saved []policy.AccessUser
	keyboard := state.Keyboard
	compliance := ""
	if cached, cacheOK := OpenCache(dir, pinned); cacheOK {
		doc = cached.Policy
		grants = append([]policy.Grant{}, cached.Grants...)
		saved = cached.Subjects
		compliance = cached.Compliance
	}
	grants = append(grants, state.LocalGrants...)
	local := platform.ReadSessions()
	subjects := platform.BindSubjects(local, saved)
	host, _ := os.Hostname()
	prepare(enforcer, subjects, state.EndpointID, host, keyboard, compliance, doc.Scan)
	prepareGroups(enforcer, state.EndpointGroupIDs)
	devices, err := enforcer.Scan()
	if err != nil {
		return err
	}
	if err := enforcer.Apply(doc, grants, devices); err != nil {
		return err
	}
	bundle, err := remote.PolicyFor(consoleSessions(local), pinned)
	if err != nil {
		state.LastSyncError = err.Error()
		_ = Save(dir, state)
	}
	if err == nil {
		doc = bundle.Policy
		grants = append([]policy.Grant{}, bundle.Grants...)
		grants = append(grants, state.LocalGrants...)
		subjects = platform.BindSubjects(local, bundle.Subjects)
		compliance = bundle.Compliance
		state.Policy = bundle.Policy
		state.Grants = bundle.Grants
		if bundle.UninstallPINHash != "" {
			state.UninstallPINHash = bundle.UninstallPINHash
		}
		if len(bundle.EndpointGroupIDs) > 0 {
			state.EndpointGroupIDs = append([]string{}, bundle.EndpointGroupIDs...)
		}
		state.EndpointIPAddresses = append([]string{}, bundle.EndpointContext.IPAddresses...)
		state.EndpointTags = append([]string{}, bundle.EndpointContext.Tags...)
		if state.SigningKey == "" {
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
		flushQueuedRequests(dir, remote)
		if err := reportSignatureSync(syncBundleSignatures(dir, bundle, remote, &state)); err != nil {
			_ = Save(dir, state)
			return err
		}
		if bundle.Update != nil {
			MaybeApplyUpdate(dir, &state, remote, bundle.Update)
		}
		_ = Save(dir, state)
		_ = SealCache(dir, bundle.Signed, bundle.Signature)
		prepare(enforcer, subjects, state.EndpointID, host, keyboard, compliance, doc.Scan)
		prepareGroups(enforcer, state.EndpointGroupIDs)
		devices, err = enforcer.Scan()
		if err != nil {
			return err
		}
		if err := enforcer.Apply(doc, grants, devices); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	ips := state.EndpointIPAddresses
	if len(ips) == 0 {
		ips = platform.LocalAddresses()
	}
	computer := policy.AccessComputer{EndpointID: state.EndpointID, Hostname: host, Compliance: compliance, GroupIDs: state.EndpointGroupIDs, IPAddresses: ips, Tags: state.EndpointTags}
	spool := OpenSpool(dir)
	var events []client.Event
	combined := append(platform.EventsOnChange(platform.EventsFrom(doc, grants, devices, now, subjects, computer)), extra...)
	_ = platform.SaveSeenDevices(seenDevicesPath(dir))
	policyName := state.AppliedPolicyName
	if policyName == "" {
		policyName = state.AppliedPolicyID
	}
	RecordScan(dir, combined, state.AppliedPolicyID, policyName, LoadRuntime(dir).DryRun, now)
	for _, event := range combined {
		id, idErr := spool.MintID(state.EndpointID)
		if idErr != nil {
			id = fmt.Sprintf("%s-%d", state.EndpointID, now.UnixNano())
		}
		events = append(events, client.Event{
			ClientEventID: id,
			ObservedAt:    now.Format(time.RFC3339),
			Type:          event.Type, Decision: event.Decision, RuleID: event.RuleID, Detail: event.Detail, Device: event.Device,
			PolicyID:      state.AppliedPolicyID, PolicyName: policyName, RuleName: event.RuleName,
		})
	}
	// Inventory and usage are snapshots. The next check-in sends them again, so only the audit events are spooled.
	_, _ = spool.Append(events)
	flushSpool(spool, remote)
	inventory := make([]policy.Device, 0, len(devices))
	for _, device := range devices {
		inventory = append(inventory, policy.Device{VendorID: device.VendorID, ProductID: device.ProductID, Serial: device.Serial, Class: device.Class, Name: device.Name, Encrypted: device.Encrypted, Baseline: device.Baseline})
	}
	_ = remote.Inventory(inventory)
	var usage []client.UsageRecord
	for _, effect := range platform.Effects(doc, grants, devices, now, subjects, computer) {
		if effect.Decision.Action == policy.Block || (effect.Device.Class != "storage" && effect.Device.Class != "volume") {
			continue
		}
		access := "write"
		if effect.Decision.ReadOnly || effect.Decision.Action == policy.Audit {
			access = "read"
		}
		usage = append(usage, client.UsageRecord{ObservedAt: now.Format(time.RFC3339), VendorID: effect.Device.VendorID, ProductID: effect.Device.ProductID, Serial: effect.Device.Serial, Bytes: effect.Device.Bytes, Access: access})
	}
	if len(usage) > 0 {
		_ = remote.Usage(usage)
	}
	if records := captureForensics(dir, doc, devices, subjects, grants, computer, now); len(records) > 0 {
		_ = remote.ReportForensics(records)
	}
	flushBreakGlass(dir, &state, remote)
	groups, reportGroups := platform.DomainGroups()
	applied := appliedFrom(state)
	update := LoadUpdateStatus(dir)
	if applied == nil {
		applied = &client.AppliedPolicy{}
	}
	applied.TrayVersion = update.TrayVersion
	applied.UpdateStatus = update.Status
	applied.UpdateError = update.Error
	beat, beatErr := remote.HeartbeatUpdate(brand.Load().Version, "", groups, reportGroups, applied)
	if beatErr == nil {
		MaybeApplyUpdate(dir, &state, remote, beat.Update)
		syncPatches(dir, remote, beat.PatchJobs)
	} else {
		_ = remote.Heartbeat(brand.Load().Version, "", groups, reportGroups, applied)
		syncPatches(dir, remote, nil)
	}
	if remote.Token != state.Token {
		state.Token = remote.Token
		_ = Save(dir, state)
	}
	checked, err := enforcer.Scan()
	if err != nil {
		return err
	}
	lastCycleWarning = enforcementWarning(dir, doc, grants, checked, subjects, computer)
	return nil
}

func seenDevicesPath(dir string) string {
	return filepath.Join(dir, "seen-devices.json")
}

func enforcementWarning(dir string, doc policy.Document, grants []policy.Grant, devices []platform.Observed, subjects []policy.AccessUser, computer policy.AccessComputer) string {
	if LoadRuntime(dir).DryRun {
		return ""
	}
	for _, effect := range platform.Effects(doc, grants, devices, time.Now(), subjects, computer) {
		if !effect.Deauthorize || (effect.Device.Class != "storage" && effect.Device.Class != "volume") {
			continue
		}
		// Windows never reports the Linux sysfs authorized flag. An empty value
		// means the device is still present, which is expected until disable completes.
		if effect.Device.Authorized == "" || effect.Device.Authorized == "0" {
			continue
		}
		return fmt.Sprintf("storage device %s is still authorized", effect.Device.Instance)
	}
	return ""
}

func reportSignatureSync(err error) error {
	if err == nil {
		return nil
	}
	fmt.Fprintf(os.Stderr, "signature sync: %s\n", err.Error())
	return fmt.Errorf("signature sync: %s", err.Error())
}

func prepare(enforcer platform.Enforcer, subjects []policy.AccessUser, endpointID, hostname, keyboard, compliance string, scan policy.ScanSettings) {
	if setter, ok := enforcer.(accessSetter); ok {
		setter.SetAccess(subjects, endpointID, hostname, keyboard, compliance, scan)
	}
}

func prepareGroups(enforcer platform.Enforcer, groups []string) {
	if setter, ok := enforcer.(groupSetter); ok {
		setter.SetEndpointGroups(groups)
	}
}

func appliedFrom(state State) *client.AppliedPolicy {
	if state.AppliedPolicyHash == "" {
		return nil
	}
	return &client.AppliedPolicy{
		Version: state.AppliedPolicyVersion, Hash: state.AppliedPolicyHash, SyncGeneration: state.AppliedSyncGeneration,
		SignatureSHA256: state.AppliedSignatureSHA256, SignatureVersion: state.AppliedSignatureVersion,
		YaraSHA256: state.AppliedYaraSHA256, YaraVersion: state.AppliedYaraVersion,
	}
}

func flushSpool(spool *Spool, remote interface {
	Events([]client.Event) ([]string, error)
}) {
	for {
		pending, err := spool.Pending(100)
		if err != nil || len(pending) == 0 {
			return
		}
		accepted, err := remote.Events(pending)
		if err != nil {
			return
		}
		if len(accepted) == 0 {
			return
		}
		_ = spool.Ack(accepted)
		if len(accepted) < len(pending) {
			return
		}
	}
}

func consoleSessions(users []policy.AccessUser) []client.ConsoleSession {
	out := make([]client.ConsoleSession, 0, len(users))
	for _, user := range users {
		out = append(out, client.ConsoleSession{UPN: user.UPN, SID: user.SID, Name: user.Name, ObjectID: user.ObjectID, Source: "console", Locked: user.Locked, Active: !user.Locked, GroupIDs: user.GroupIDs})
	}
	return out
}

func ConfirmKeyboard(dir, instance string) error {
	state, err := Load(dir)
	if err != nil {
		return err
	}
	state.Keyboard = instance
	return Save(dir, state)
}

func decodeKey(encoded string) []byte {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}
