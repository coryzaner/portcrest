//go:build windows

package platform

import (
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"usbcontrol.dev/agent/internal/policy"
)

func TestDevInfoDataCoversReservedPointer(t *testing.T) {
	var data windows.DevInfoData
	size := unsafe.Sizeof(data)
	if size < 32 {
		t.Fatalf("DevInfoData is %d bytes", size)
	}
}

func TestRegistryRoundTrip(t *testing.T) {
	doc := policy.Document{USB: policy.USB{DefaultAction: "block", Rules: []policy.Rule{{
		Action: "allow", VendorID: "1a2b", ProductID: "1001", Serial: "ABC",
	}}}}
	plan := WindowsPlan(doc, nil, nil, policy.AccessComputer{}, nil, time.Now(), nil)
	const prefix = `Software\USBControl\AgentTest\`
	for i := range plan.Registry {
		plan.Registry[i].Key = prefix + plan.Registry[i].Key
	}
	if err := ApplyRegistry(registry.CURRENT_USER, plan.Registry); err != nil {
		t.Fatal(err)
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, prefix+`Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions\DenyDeviceIDs`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	got, _, err := key.GetStringValue("1")
	if err != nil {
		t.Fatal(err)
	}
	if got != `USB\Class_08` {
		t.Fatalf("deny list %q", got)
	}
}
