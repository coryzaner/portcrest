package ipc

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

type Peer struct {
	OK  bool
	PID int
	UID int
	GID int
	SID string
}

type Request struct {
	Op         string `json:"op"`
	Reason     string `json:"reason,omitempty"`
	Minutes    int    `json:"minutes,omitempty"`
	VendorID   string `json:"vendorId,omitempty"`
	ProductID  string `json:"productId,omitempty"`
	Serial     string `json:"serial,omitempty"`
	ClassName  string `json:"className,omitempty"`
	Name       string `json:"name,omitempty"`
	Code       string `json:"code,omitempty"`
	SubjectUPN string `json:"subjectUpn,omitempty"`
	SubjectSID string `json:"subjectSid,omitempty"`
}

type Response struct {
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	EndpointID    string `json:"endpointId,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	Detail        string `json:"detail,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	PolicyVersion int    `json:"policyVersion,omitempty"`
	PolicyHash    string `json:"policyHash,omitempty"`
	CachedAt      string `json:"cachedAt,omitempty"`
	SyncStatus    string `json:"syncStatus,omitempty"`
	ScanPhase     string `json:"scanPhase,omitempty"`
	ScanMessage   string `json:"scanMessage,omitempty"`
	ScanOutcome   string `json:"scanOutcome,omitempty"`
	ScanThreat    string `json:"scanThreat,omitempty"`
	ScanProgress  int    `json:"scanProgress,omitempty"`
	DryRun        bool   `json:"dryRun,omitempty"`
	ConsoleURL    string `json:"consoleUrl,omitempty"`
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
	if err := json.NewDecoder(io.LimitReader(conn, 32*1024)).Decode(&resp); err != nil {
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
