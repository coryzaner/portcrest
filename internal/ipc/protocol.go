package ipc

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

type Peer struct {
	OK     bool
	PID    int
	UID    int
	GID    int
	SID    string
	Name   string
	Domain string
	Logon  string
	UPN    string
}

const maxIPCBytes = 256 * 1024

type Request struct {
	Op         string `json:"op"`
	Reason     string `json:"reason,omitempty"`
	Minutes    int    `json:"minutes,omitempty"`
	VendorID   string `json:"vendorId,omitempty"`
	ProductID  string `json:"productId,omitempty"`
	Serial     string `json:"serial,omitempty"`
	ClassName  string `json:"className,omitempty"`
	Name       string `json:"name,omitempty"`
	Access     string `json:"access,omitempty"`
	Scope      string `json:"scope,omitempty"`
	Code       string `json:"code,omitempty"`
	SubjectUPN string `json:"subjectUpn,omitempty"`
	SubjectSID string `json:"subjectSid,omitempty"`
	PIN        string `json:"pin,omitempty"`
	Hours      int    `json:"hours,omitempty"`
	GrantID    string `json:"grantId,omitempty"`
}

// TrayEvent is a recent USB decision the endpoint UI can show. It never carries secrets.
type TrayEvent struct {
	ObservedAt string `json:"observedAt"`
	Name       string `json:"name,omitempty"`
	VendorID   string `json:"vendorId,omitempty"`
	ProductID  string `json:"productId,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Class      string `json:"class,omitempty"`
	Action     string `json:"action"`
	Decision   string `json:"decision,omitempty"`
	PolicyID   string `json:"policyId,omitempty"`
	PolicyName string `json:"policyName,omitempty"`
	RuleID     string `json:"ruleId,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// TrayGrant is an active temporary access grant without the unlock token.
type TrayGrant struct {
	ID        string `json:"id,omitempty"`
	VendorID  string `json:"vendorId,omitempty"`
	ProductID string `json:"productId,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Class     string `json:"class,omitempty"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	Access    string `json:"access,omitempty"`
	Source    string `json:"source,omitempty"`
}

// TrayDevice is one USB device currently attached to this computer.
type TrayDevice struct {
	Name      string `json:"name,omitempty"`
	VendorID  string `json:"vendorId,omitempty"`
	ProductID string `json:"productId,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Class     string `json:"class,omitempty"`
	Instance  string `json:"instance,omitempty"`
}

// TrayRequest is a local record of a just-in-time access request submitted from this computer.
type TrayRequest struct {
	ID          string `json:"id,omitempty"`
	SubmittedAt string `json:"submittedAt"`
	Name        string `json:"name,omitempty"`
	VendorID    string `json:"vendorId,omitempty"`
	ProductID   string `json:"productId,omitempty"`
	Serial      string `json:"serial,omitempty"`
	Class       string `json:"class,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Minutes     int    `json:"minutes,omitempty"`
	Access      string `json:"access,omitempty"`
	Status      string `json:"status,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

type Response struct {
	OK             bool          `json:"ok"`
	Error          string        `json:"error,omitempty"`
	EndpointID     string        `json:"endpointId,omitempty"`
	Hostname       string        `json:"hostname,omitempty"`
	Detail         string        `json:"detail,omitempty"`
	ExpiresAt      string        `json:"expiresAt,omitempty"`
	PolicyVersion  int           `json:"policyVersion,omitempty"`
	PolicyHash     string        `json:"policyHash,omitempty"`
	PolicyID       string        `json:"policyId,omitempty"`
	PolicyName     string        `json:"policyName,omitempty"`
	DefaultPosture string        `json:"defaultPosture,omitempty"`
	RuleSummary    string        `json:"ruleSummary,omitempty"`
	CachedAt       string        `json:"cachedAt,omitempty"`
	LastSyncAt     string        `json:"lastSyncAt,omitempty"`
	SyncStatus     string        `json:"syncStatus,omitempty"`
	ScanPhase      string        `json:"scanPhase,omitempty"`
	ScanMessage    string        `json:"scanMessage,omitempty"`
	ScanOutcome    string        `json:"scanOutcome,omitempty"`
	ScanThreat     string        `json:"scanThreat,omitempty"`
	ScanProgress   int           `json:"scanProgress,omitempty"`
	DryRun         bool          `json:"dryRun,omitempty"`
	ConsoleURL     string        `json:"consoleUrl,omitempty"`
	Events         []TrayEvent   `json:"events,omitempty"`
	Grants         []TrayGrant   `json:"grants,omitempty"`
	Requests       []TrayRequest `json:"requests,omitempty"`
	Devices        []TrayDevice  `json:"devices,omitempty"`
	USBDefault     string        `json:"usbDefault,omitempty"`
	StorageDefault string        `json:"storageDefault,omitempty"`
	AgentVersion   string        `json:"agentVersion,omitempty"`
	TrayVersion    string        `json:"trayVersion,omitempty"`
	UpdateStatus   string        `json:"updateStatus,omitempty"`
	TargetVersion  string        `json:"targetVersion,omitempty"`
	StopToken      string        `json:"stopToken,omitempty"`
	RequestID      string        `json:"requestId,omitempty"`
	SubmittedAt    string        `json:"submittedAt,omitempty"`
	RebootRequired bool          `json:"rebootRequired,omitempty"`
	RebootDetail   string        `json:"rebootDetail,omitempty"`
	MaxDeferrals    int           `json:"maxDeferrals,omitempty"`
	DeferralCount   int           `json:"deferralCount,omitempty"`
	QueueEvents     int           `json:"queueEvents,omitempty"`
	QueueRequests   int           `json:"queueRequests,omitempty"`
	LastSyncError   string        `json:"lastSyncError,omitempty"`
	IPCStatus       string        `json:"ipcStatus,omitempty"`
	ExportPath      string        `json:"exportPath,omitempty"`
}

type Handler func(Peer, Request) Response

func Dispatch(peer Peer, req Request, handler Handler) Response {
	if err := Authorize(peer); err != nil {
		return Response{OK: false, Error: "The caller is not allowed to use this service."}
	}
	return handler(peer, req)
}

func exchange(conn io.ReadWriteCloser, req Request) (Response, error) {
	defer conn.Close()
	if deadline, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = deadline.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, maxIPCBytes)).Decode(&resp); err != nil {
		return Response{}, err
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "the request was refused"
		}
		return resp, fmt.Errorf("%s", resp.Error)
	}
	return resp, nil
}
