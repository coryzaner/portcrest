package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
	"usbcontrol.dev/agent/internal/support"
	"usbcontrol.dev/agent/internal/usbids"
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
		case "end-grant":
			return localEndGrant(dir, peer, req, enforcer)
		case "diagnostics":
			return localDiagnostics(dir, enforcer)
		case "support-snapshot":
			return localSupportSnapshot(dir, enforcer)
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
		Devices: attachedDevices(enforcer), LastSyncError: state.LastSyncError, IPCStatus: "Agent service reachable",
		QueueEvents: spoolDepth(dir), QueueRequests: OpenRequestQueue(dir).Depth(),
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
			Name: usbids.FriendlyName(device.VendorID, device.ProductID, device.Name), VendorID: device.VendorID, ProductID: device.ProductID,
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
	device := policy.Device{VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, Class: req.ClassName, Name: usbids.FriendlyName(req.VendorID, req.ProductID, req.Name)}
	clientRequestID := mintClientRequestID()
	requestID, err := clientFrom(dir, state).RequestWithID(strings.TrimSpace(req.Reason), req.Minutes, device, user, req.Access, clientRequestID)
	if err != nil {
		if client.OfflineError(err) {
			item := QueuedRequest{
				ClientRequestID: clientRequestID, Reason: strings.TrimSpace(req.Reason), Minutes: req.Minutes, Access: req.Access,
				Device: device, User: user, QueuedAt: time.Now().UTC().Format(time.RFC3339),
			}
			if qerr := OpenRequestQueue(dir).Enqueue(item); qerr != nil {
				return ipc.Response{OK: false, Error: "The request could not be queued while offline."}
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
				ID: clientRequestID, Name: device.Name, VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial,
				Class: req.ClassName, Reason: strings.TrimSpace(req.Reason), Minutes: minutes, Access: access, Status: "pending",
				Comment: "Queued until the console is reachable.",
			})
			return ipc.Response{OK: true, Detail: "The console is unreachable. The request was queued and will submit when connectivity returns.", RequestID: recorded.ID, SubmittedAt: recorded.SubmittedAt}
		}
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
		ID: requestID, Name: device.Name, VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial,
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

func mintClientRequestID() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "req-" + time.Now().UTC().Format("20060102150405.000000000")
	}
	return "req-" + time.Now().UTC().Format("20060102150405") + "-" + hex.EncodeToString(buf[:])
}

func spoolDepth(dir string) int {
	pending, err := OpenSpool(dir).Pending(20000)
	if err != nil {
		return 0
	}
	return len(pending)
}

func localEndGrant(dir string, peer ipc.Peer, req ipc.Request, enforcer platform.Enforcer) ipc.Response {
	state, err := Load(dir)
	if err != nil || state.EndpointID == "" {
		return ipc.Response{OK: false, Error: "This computer is not enrolled."}
	}
	if _, ok := requestUser(peer); !ok {
		return ipc.Response{OK: false, Error: "Sign in on this computer before ending temporary access."}
	}
	grantID := strings.TrimSpace(req.GrantID)
	if grantID == "" {
		return ipc.Response{OK: false, Error: "Choose the temporary access grant to end."}
	}
	owned := false
	for _, grant := range state.Grants {
		if grant.ID == grantID {
			owned = true
			break
		}
	}
	if !owned {
		for _, req := range RecentRequests(dir) {
			if req.ID == grantID && strings.EqualFold(req.Status, "approved") {
				owned = true
				break
			}
		}
	}
	if !owned {
		return ipc.Response{OK: false, Error: "That temporary access grant is not active on this computer."}
	}
	if err := clientFrom(dir, state).EndGrant(grantID); err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	kept := state.Grants[:0]
	for _, grant := range state.Grants {
		if grant.ID != grantID {
			kept = append(kept, grant)
		}
	}
	state.Grants = kept
	_ = Save(dir, state)
	MarkRequestEnded(dir, grantID)
	applied := pullAndApply(dir, &state, clientFrom(dir, state), enforcer)
	if !applied.OK {
		if enforcer != nil {
			_ = applyBundle(enforcer, client.PolicyBundle{Policy: state.Policy, Grants: state.Grants, Subjects: nil}, &state)
		}
		return ipc.Response{OK: true, Detail: "Temporary access ended on this computer. Policy will refresh when the console is reachable.", Grants: publicGrants(state, time.Now().UTC()), Requests: RecentRequests(dir)}
	}
	applied.Detail = "Temporary access ended."
	applied.Requests = RecentRequests(dir)
	applied.Grants = publicGrants(state, time.Now().UTC())
	return applied
}

func localDiagnostics(dir string, enforcer platform.Enforcer) ipc.Response {
	resp := localStatus(dir, enforcer)
	if !resp.OK {
		return resp
	}
	resp.Detail = "Diagnostics snapshot"
	resp.IPCStatus = "Agent service reachable"
	return resp
}

func localSupportSnapshot(dir string, enforcer platform.Enforcer) ipc.Response {
	resp := localDiagnostics(dir, enforcer)
	if !resp.OK {
		return resp
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return ipc.Response{OK: false, Error: "The diagnostics snapshot could not be prepared."}
	}
	resp.Detail = string(support.RedactJSON(raw))
	return resp
}
