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

func LocalHandler(dir string, enforcers ...platform.Enforcer) ipc.Handler {
	var enforcer platform.Enforcer
	if len(enforcers) > 0 {
		enforcer = enforcers[0]
	}
	return func(_ ipc.Peer, req ipc.Request) ipc.Response {
		switch req.Op {
		case "status", "scan-status":
			return localStatus(dir)
		case "request":
			return localRequest(dir, req)
		case "unlock":
			return localUnlock(dir, req)
		case "sync":
			return localSync(dir, enforcer)
		default:
			return ipc.Response{OK: false, Error: "That request was not recognized."}
		}
	}
}

func localStatus(dir string) ipc.Response {
	state, err := Load(dir)
	if err != nil || state.EndpointID == "" {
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
	}
	update := LoadUpdateStatus(dir)
	resp.AgentVersion = update.AgentVersion
	resp.TrayVersion = update.TrayVersion
	resp.TargetVersion = update.TargetVersion
	resp.UpdateStatus = UpdateStatusLabel(update.AgentVersion, update.TargetVersion, update.Status, update.Error)
	if update.Error != "" && (update.Status == "failed" || update.Status == "rolled_back") {
		resp.UpdateStatus = resp.UpdateStatus + " · " + update.Error
	}
	if scanStatus, err := client.ReadStatus(dir); err == nil {
		resp.ScanPhase = scanStatus.Phase
		resp.ScanMessage = scanStatus.Message
		resp.ScanOutcome = scanStatus.Outcome
		resp.ScanThreat = scanStatus.Threat
		resp.ScanProgress = scanStatus.Progress
	}
	return resp
}

func localRequest(dir string, req ipc.Request) ipc.Response {
	state, err := Load(dir)
	if err != nil {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	if strings.TrimSpace(req.Reason) == "" {
		return ipc.Response{OK: false, Error: "Add a short reason so an admin knows why this is needed."}
	}
	user, ok := consoleUser(req.SubjectUPN, req.SubjectSID)
	if !ok {
		return ipc.Response{OK: false, Error: "Sign in on this computer before requesting access."}
	}
	device := policy.Device{VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, Class: req.ClassName, Name: req.Name}
	if err := clientFrom(state).Request(strings.TrimSpace(req.Reason), req.Minutes, device, user); err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	minutes := req.Minutes
	if minutes <= 0 {
		minutes = 60
	}
	RecordRequest(dir, ipc.TrayRequest{
		Name: req.Name, VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial,
		Class: req.ClassName, Reason: strings.TrimSpace(req.Reason), Minutes: minutes, Status: "pending",
	})
	return ipc.Response{OK: true, Detail: "Request submitted."}
}

func localUnlock(dir string, req ipc.Request) ipc.Response {
	state, err := Load(dir)
	if err != nil {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	user, ok := consoleUser(req.SubjectUPN, req.SubjectSID)
	if !ok {
		return ipc.Response{OK: false, Error: "Sign in on this computer before using an unlock code."}
	}
	device := policy.Device{VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, Class: req.ClassName}
	until, err := ApplyUnlock(dir, req.Code, device, user, time.Now())
	if err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	_ = clientFrom(state).ReportUnlock(req.Code, device)
	return ipc.Response{OK: true, ExpiresAt: until, Detail: "Unlocked."}
}

func consoleUser(upn, sid string) (policy.AccessUser, bool) {
	var active []policy.AccessUser
	for _, user := range platform.ReadSessions() {
		if user.Locked || (strings.TrimSpace(user.UPN) == "" && strings.TrimSpace(user.SID) == "") {
			continue
		}
		active = append(active, user)
	}
	if strings.TrimSpace(upn) == "" && strings.TrimSpace(sid) == "" {
		if len(active) == 0 {
			return policy.AccessUser{}, false
		}
		return active[0], true
	}
	for _, user := range active {
		if upn != "" && strings.EqualFold(user.UPN, upn) {
			return user, true
		}
		if sid != "" && strings.EqualFold(user.SID, sid) {
			return user, true
		}
	}
	return policy.AccessUser{}, false
}

func clientFrom(state State) *client.Client {
	return &client.Client{
		Server: state.Server, Token: state.Token, CAFile: state.CAFile, CAPEM: state.CAPEM,
		CertPEM: state.CertPEM, KeyPEM: state.KeyPEM, SystemRoots: state.SystemRoots,
	}
}
