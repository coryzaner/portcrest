package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"usbcontrol.dev/agent/internal/ipc"
)

func TestLocalStatusReportsDryRunWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, State{EndpointID: "ep_tray", Token: "secret-token", KeyPEM: "PRIVATE KEY"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveRuntime(dir, Runtime{DryRun: true, ConsoleURL: "https://console.example"}); err != nil {
		t.Fatal(err)
	}
	resp := LocalHandler(dir)(ipc.Peer{OK: true, PID: 1}, ipc.Request{Op: "status"})
	raw, _ := json.Marshal(resp)
	if !resp.OK || !resp.DryRun || resp.ConsoleURL != "https://console.example" {
		t.Fatalf("%s", raw)
	}
	if strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("%s", raw)
	}
}
