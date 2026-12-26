package agent

import (
	"os"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

var readInteractiveSessions = platform.ReadSessions

func LocalHandler(dir string, enforcers ...platform.Enforcer) ipc.Handler {
	var enforcer platform.Enforcer
	if len(enforcers) > 0 {
		enforcer = enforcers[0]
	}
	return func(peer ipc.Peer, req ipc.Request) ipc.Response {
		switch req.Op {
		case "status", "scan-status":
			return localStatus(dir, enforcer)
		case "request":
			return localRequest(dir, peer, req)
		case "unlock":
			return localUnlock(dir, peer, req)
		case "sync":
			return localSync(dir, enforcer)
		case "authorize-stop":
			return localAuthorizeStop(dir, req)
		case "reboot-now":
			return localRebootNow(dir)
		case "reboot-snooze":
			return localRebootSnooze(dir, req)
		default:
			return ipc.Response{OK: false, Error: "That request was not recognized."}
		}
	}
}

func localStatus(dir string, enforcer platform.Enforcer) ipc.Response {
	state, err := Load(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return ipc.Response{OK: false, Error: "This computer is not enrolled."}
		}
		return ipc.Response{OK: false, Error: "The agent could not read local status."}
	}
	if state.EndpointID == "" {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	host, _ := os.Hostname()
	runtime := LoadRuntime(dir)
	now := time.Now().UTC()
	doc := state.Policy
	policyID := state.AppliedPolicyID
	policyName := state.AppliedPolicyName
	cachedAt := ""
	if cached, ok := OpenCache(dir, decodeKey(state.SigningKey)); ok {
		if cached.Policy.USB.DefaultAction != "" || cached.Policy.Storage.DefaultAccess != "" || len(cached.Policy.USB.Rules) > 0 {
			doc = cached.Policy
		}
		if cached.PolicyID != "" {
			policyID = cached.PolicyID
		}
		if cached.PolicyName != "" {
			policyName = cached.PolicyName
		}
		cachedAt = cached.CachedAt
		if state.AppliedPolicyVersion == 0 {
			state.AppliedPolicyVersion = cached.Version
		}
	}
	if policyName == "" {
		policyName = policyID
	}
	status, lastSync := syncStatusFor(state, cachedAt, now)
	resp := ipc.Response{
		OK: true, EndpointID: state.EndpointID, Hostname: host, Detail: "enrolled",
		DryRun: runtime.DryRun, ConsoleURL: runtime.ConsoleURL,
		PolicyVersion: state.AppliedPolicyVersion, PolicyHash: state.AppliedPolicyHash,
		PolicyID: policyID, PolicyName: policyName, DefaultPosture: DefaultPosture(doc),
		RuleSummary: RuleSummary(doc, policyName), CachedAt: cachedAt, LastSyncAt: lastSync, SyncStatus: status,
		Events: RecentEvents(dir), Grants: publicGrants(state, now), Requests: RecentRequests(dir),
		USBDefault: doc.USB.DefaultAction, StorageDefault: doc.Storage.DefaultAccess,
		Devices: attachedDevices(enforcer),
	}
	update := LoadUpdateStatus(dir)
	resp.AgentVersion = update.AgentVersion
	resp.TrayVersion = update.TrayVersion
	resp.TargetVersion = update.TargetVersion
	resp.UpdateStatus = UpdateStatusLabel(update.AgentVersion, update.TargetVersion, update.Status, update.Error)
	if update.Error != "" && (update.Status == "failed" || update.Status == "rolled_back") {
		resp.UpdateStatus = resp.UpdateStatus + " · " + update.Error
	}
	reboot := loadRebootState(dir)
	resp.RebootRequired = reboot.Required
	resp.RebootDetail = reboot.Detail
	resp.MaxDeferrals = reboot.MaxDeferrals
	resp.DeferralCount = reboot.DeferralCount
	if scanStatus, err := client.ReadStatus(dir); err == nil {
		resp.ScanPhase = scanStatus.Phase
		resp.ScanMessage = scanStatus.Message
		resp.ScanOutcome = scanStatus.Outcome
		resp.ScanThreat = scanStatus.Threat
		resp.ScanProgress = scanStatus.Progress
	}
	return resp
}

func attachedDevices(enforcer platform.Enforcer) []ipc.TrayDevice {
	if enforcer == nil {
		return nil
	}
	observed, err := enforcer.Scan()
	if err != nil {
		return nil
	}
	out := make([]ipc.TrayDevice, 0, len(observed))
	for _, device := range observed {
		if device.Hub || device.Class == "hub" {
			continue
		}
		out = append(out, ipc.TrayDevice{
			Name: device.Name, VendorID: device.VendorID, ProductID: device.ProductID,
			Serial: device.Serial, Class: device.Class, Instance: device.Instance,
		})
	}
	return out
}

func localRequest(dir string, peer ipc.Peer, req ipc.Request) ipc.Response {
	state, err := Load(dir)
	if err != nil {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	if strings.TrimSpace(req.Reason) == "" {
		return ipc.Response{OK: false, Error: "Add a short reason so an admin knows why this is needed."}
	}
	user, ok := requestUser(peer)
	if !ok {
		return ipc.Response{OK: false, Error: "Sign in on this computer before requesting access."}
	}
	device := policy.Device{VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, Class: req.ClassName, Name: req.Name}
	requestID, err := clientFrom(dir, state).Request(strings.TrimSpace(req.Reason), req.Minutes, device, user, req.Access)
	if err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	minutes := req.Minutes
	if minutes <= 0 {
		minutes = 60
	}
	access := req.Access
	if access != "read" {
		access = "write"
	}
	recorded := RecordRequest(dir, ipc.TrayRequest{
		ID: requestID, Name: req.Name, VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial,
		Class: req.ClassName, Reason: strings.TrimSpace(req.Reason), Minutes: minutes, Access: access, Status: "pending",
	})
	return ipc.Response{OK: true, Detail: "Request submitted.", RequestID: recorded.ID, SubmittedAt: recorded.SubmittedAt}
}

func localUnlock(dir string, peer ipc.Peer, req ipc.Request) ipc.Response {
	state, err := Load(dir)
	if err != nil {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	user, ok := requestUser(peer)
	if !ok {
		return ipc.Response{OK: false, Error: "Sign in on this computer before using an unlock code."}
	}
	device := policy.Device{VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, Class: req.ClassName}
	if strings.HasPrefix(strings.TrimSpace(req.Code), "v2.") {
		until, err := ApplyBreakGlass(dir, req.Code, time.Now().UTC())
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		_ = clientFrom(dir, state).ReportBreakGlass(req.Code)
		return ipc.Response{OK: true, ExpiresAt: until, Detail: "Break-glass unlock accepted."}
	}
	until, err := ApplyUnlock(dir, req.Code, device, user, time.Now())
	if err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	_ = clientFrom(dir, state).ReportUnlock(req.Code, device)
	return ipc.Response{OK: true, ExpiresAt: until, Detail: "Unlocked."}
}

func requestUser(peer ipc.Peer) (policy.AccessUser, bool) {
	if peer.InteractiveUser() {
		user := policy.AccessUser{
			SID:   strings.TrimSpace(peer.SID),
			Name:  strings.TrimSpace(peer.Name),
			Logon: strings.TrimSpace(peer.Logon),
			UPN:   strings.TrimSpace(peer.UPN),
		}
		if user.Logon == "" {
			user.Logon = platform.WindowsLogon(peer.Domain, peer.Name)
		}
		if user.Name == "" {
			user.Name = firstNonEmptyAgent(user.Logon, user.UPN, user.SID)
		}
		if user.UPN == "" {
			user.UPN = firstNonEmptyAgent(user.Logon, user.Name, user.SID)
		}
		if user.SID != "" {
			user.ObjectID = policy.ObjectIDFromEntraSID(user.SID)
		}
		if user.UPN != "" || user.SID != "" {
			return user, true
		}
	}
	return consoleUser()
}

func consoleUser() (policy.AccessUser, bool) {
	for _, user := range readInteractiveSessions() {
		if user.Locked || (strings.TrimSpace(user.UPN) == "" && strings.TrimSpace(user.SID) == "") {
			continue
		}
		return user, true
	}
	return policy.AccessUser{}, false
}

func firstNonEmptyAgent(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func clientFrom(dir string, state State) *client.Client {
	remote := &client.Client{
		Server: state.Server, Token: state.Token, CAFile: state.CAFile, CAPEM: state.CAPEM,
		CertPEM: state.CertPEM, KeyPEM: state.KeyPEM, SystemRoots: state.SystemRoots,
		EndpointID: state.EndpointID, DataDir: dir,
	}
	if key, err := client.LoadOrCreateDeviceKey(dir); err == nil {
		remote.DeviceKey = key
	}
	return remote
}
