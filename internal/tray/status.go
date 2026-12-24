package tray

import (
	"fmt"
	"strings"

	"usbcontrol.dev/agent/internal/ipc"
)

type View struct {
	Connected bool
	Enrolled  bool
	DryRun    bool
	Hostname  string
	Endpoint  string
	Mode      string
	Tooltip   string
	Detail    string
	Console   string
	Scan      string
}

func FromResponse(resp ipc.Response, err error, console string) View {
	if err != nil {
		return OfflineView(console, true)
	}
	host := strings.TrimSpace(resp.Hostname)
	if host == "" {
		host = "this computer"
	}
	mode := "Enforcing"
	if resp.DryRun {
		mode = "Dry-run"
	}
	scan := strings.TrimSpace(resp.ScanMessage)
	tooltip := fmt.Sprintf("PortCrest · %s · %s", mode, host)
	detail := fmt.Sprintf("Host: %s\nEndpoint: %s\nMode: %s\nPolicy version: %d\nSync: %s", host, empty(resp.EndpointID, "not enrolled"), mode, resp.PolicyVersion, empty(resp.SyncStatus, "unknown"))
	if scan != "" {
		detail += "\nScan: " + scan
	}
	if resp.Detail != "" {
		detail += "\n" + resp.Detail
	}
	return View{
		Connected: true,
		Enrolled:  resp.EndpointID != "",
		DryRun:    resp.DryRun,
		Hostname:  host,
		Endpoint:  resp.EndpointID,
		Mode:      mode,
		Tooltip:   tooltip,
		Detail:    detail,
		Console:   console,
		Scan:      scan,
	}
}

func empty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
