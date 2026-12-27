//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/logfile"
	"usbcontrol.dev/agent/internal/support"
	"usbcontrol.dev/agent/internal/tray"
)

type trayRPCRequest struct {
	ID        string `json:"id"`
	Op        string `json:"op"`
	Text      string `json:"text"`
	Reason    string `json:"reason"`
	Minutes   int    `json:"minutes"`
	Access    string `json:"access"`
	VendorID  string `json:"vendorId"`
	ProductID string `json:"productId"`
	Serial    string `json:"serial"`
	ClassName string `json:"className"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	GrantID   string `json:"grantId"`
	PIN       string `json:"pin"`
}

type trayRPCResponse struct {
	ipc.Response
	Reconnecting bool   `json:"reconnecting"`
	Copied       bool   `json:"copied,omitempty"`
	ExportPath   string `json:"exportPath,omitempty"`
}

func handleTrayRPC(raw string) trayRPCResponse {
	var req trayRPCRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return trayRPCResponse{Response: ipc.Response{OK: false, Error: "The window request was not valid."}}
	}
	switch strings.ToLower(strings.TrimSpace(req.Op)) {
	case "status", "":
		return currentTraySnapshot()
	case "sync":
		resp, err := ipc.Call("", ipc.Request{Op: "sync"})
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: resp}
	case "request":
		resp, err := ipc.Call("", ipc.Request{
			Op: "request", Reason: req.Reason, Minutes: req.Minutes, Access: req.Access,
			VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, ClassName: req.ClassName, Name: req.Name,
		})
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: resp}
	case "unlock":
		resp, err := ipc.Call("", ipc.Request{
			Op: "unlock", Code: req.Code, VendorID: req.VendorID, ProductID: req.ProductID, Serial: req.Serial, ClassName: req.ClassName,
		})
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: resp}
	case "copy":
		if strings.TrimSpace(req.Text) == "" {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: "There is no endpoint ID to copy."}}
		}
		if err := copyText(req.Text); err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: ipc.Response{OK: true, Detail: "Copied"}, Copied: true}
	case "end-grant":
		resp, err := ipc.Call("", ipc.Request{Op: "end-grant", GrantID: req.GrantID})
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: resp}
	case "diagnostics":
		resp, err := ipc.Call("", ipc.Request{Op: "diagnostics"})
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: resp}
	case "export":
		path, err := exportSnapshot()
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: ipc.Response{OK: true, Detail: "Exported to " + path}, ExportPath: path}
	case "restart-service":
		result := restartServiceFromTray(req.PIN)
		if !result.OK {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: result.Error, Detail: result.Detail}}
		}
		return trayRPCResponse{Response: ipc.Response{OK: true, Detail: result.Detail}}
	case "restart-app":
		result := restartAppFromTray()
		if !result.OK {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: result.Error}}
		}
		return trayRPCResponse{Response: ipc.Response{OK: true, Detail: result.Detail}}
	case "bundle":
		path, err := exportSupportBundle()
		if err != nil {
			return trayRPCResponse{Response: ipc.Response{OK: false, Error: err.Error()}}
		}
		return trayRPCResponse{Response: ipc.Response{OK: true, Detail: "Support bundle saved to " + path, ExportPath: path}, ExportPath: path}
	default:
		return trayRPCResponse{Response: ipc.Response{OK: false, Error: "That window request was not recognized."}}
	}
}

func currentTraySnapshot() trayRPCResponse {
	resp, err := ipc.Call("", ipc.Request{Op: "status"})
	console := resp.ConsoleURL
	if console == "" {
		console = readConsoleURLSafe()
	}
	prev := latestView()
	view := tray.ResolvePoll(prev, resp, err, console)
	view.Reconnecting = prev.Reconnecting
	if err == nil && resp.OK {
		view.Reconnecting = false
	}
	storeLatest(view)
	out := trayRPCResponse{Response: resp, Reconnecting: view.Reconnecting}
	if err != nil && view.Connected {
		out.OK = true
		out.Error = ""
		out.Hostname = view.Hostname
		out.EndpointID = view.Endpoint
		out.DryRun = view.DryRun
		out.PolicyVersion = view.PolicyVersion
		out.PolicyName = view.PolicyName
		out.Events = view.Events
		out.Grants = view.Grants
		out.Requests = view.Requests
		out.Reconnecting = view.Reconnecting
	}
	if err != nil && !view.Connected {
		out.OK = false
		out.Error = err.Error()
	}
	return out
}

func exportSupportBundle() (string, error) {
	snap := currentTraySnapshot()
	raw, err := json.Marshal(snap.Response)
	if err != nil {
		return "", err
	}
	trayLogText := ""
	if body, readErr := os.ReadFile(trayLogPath()); readErr == nil {
		trayLogText = string(body)
	}
	dataDir := agentDataDir()
	return support.WriteBundle(support.BundleInput{
		DataDir:     dataDir,
		Destination: support.UserBundleDir(),
		TrayLog:     trayLogText,
		Snapshot:    raw,
	})
}

func trayLogPath() string {
	return logfile.TrayLogPath()
}

func agentDataDir() string {
	if programData := os.Getenv("ProgramData"); programData != "" {
		return filepath.Join(programData, "USB Control")
	}
	return ""
}

func exportSnapshot() (string, error) {
	snap := currentTraySnapshot()
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return "", err
	}
	dir, err := os.UserHomeDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	path := filepath.Join(dir, "PortCrest-export-"+time.Now().Format("20060102-150405")+".json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func readConsoleURLSafe() string {
	return readConsoleURL()
}
