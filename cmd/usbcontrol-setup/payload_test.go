package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPayloadReadyDistinguishesMissingFiles(t *testing.T) {
	if err := payloadReady(nil, os.ErrNotExist); !errors.Is(err, errMissingPayload) {
		t.Fatalf("%v", err)
	}
	if err := payloadReady([]byte("short"), nil); !errors.Is(err, errMissingPayload) {
		t.Fatalf("%v", err)
	}
	if err := payloadReady(make([]byte, 64), nil); err != nil {
		t.Fatal(err)
	}
}

func TestPayloadInstallErrorReportsWriteFailures(t *testing.T) {
	missing := payloadInstallError("agent", `C:\Program Files\USB Control\usbcontrol-agent.exe`, errMissingPayload)
	if !strings.Contains(missing, "does not include the agent binary") {
		t.Fatal(missing)
	}
	locked := payloadInstallError("agent", `C:\Program Files\USB Control\usbcontrol-agent.exe`, errors.New("The process cannot access the file because it is being used by another process."))
	if strings.Contains(locked, "does not include the agent binary") {
		t.Fatal(locked)
	}
	if !strings.Contains(locked, "Could not write") || !strings.Contains(locked, "being used by another process") {
		t.Fatal(locked)
	}
}
