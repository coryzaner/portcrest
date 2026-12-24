package client

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"usbcontrol.dev/agent/internal/scan"
)

// Surface is the local status path for the CLI and for tray or toast hooks.
type Surface struct {
	Dir string
	Out io.Writer
}

func (s Surface) Emit(status scan.Status) {
	if s.Dir != "" {
		_ = WriteStatus(s.Dir, status)
	}
	if s.Out != nil && status.Message != "" {
		fmt.Fprintln(s.Out, status.Message)
	}
	for _, hook := range trayHooks {
		hook(status)
	}
	for _, hook := range toastHooks {
		hook(status)
	}
}

func AttachSurface(dir string) func() {
	scan.DefaultSink = Surface{Dir: dir, Out: os.Stderr}
	return func() { scan.DefaultSink = nil }
}

func WriteStatus(dir string, status scan.Status) error {
	if dir == "" {
		return nil
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "scan-status.json"), raw, 0o600)
}

func ReadStatus(dir string) (scan.Status, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "scan-status.json"))
	if err != nil {
		return scan.Status{}, err
	}
	var status scan.Status
	if err := json.Unmarshal(raw, &status); err != nil {
		return scan.Status{}, err
	}
	return status, nil
}

type StatusHook func(scan.Status)

var trayHooks []StatusHook
var toastHooks []StatusHook

// RegisterTray receives each scan status for a local tray icon.
func RegisterTray(hook StatusHook) { trayHooks = append(trayHooks, hook) }

// RegisterToast receives each scan status for a local toast.
func RegisterToast(hook StatusHook) { toastHooks = append(toastHooks, hook) }

func ResetHooks() {
	trayHooks = nil
	toastHooks = nil
}
