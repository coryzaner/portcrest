package tray

import (
	"os"
	"strings"
)

// RegisterDesktopIntegration prepares unpackaged Windows toast delivery for the
// current process executable. Tray startup should call this.
func RegisterDesktopIntegration() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return RegisterDesktopIntegrationFor(exe)
}

// RegisterDesktopIntegrationFor registers the Start Menu shortcut and
// portcrest: protocol against an explicit tray executable path.
func RegisterDesktopIntegrationFor(trayExePath string) error {
	return registerDesktopIntegrationFor(trayExePath)
}

// ToastDeliveryReady reports whether the Start Menu shortcut and protocol
// handler needed for unpackaged WinRT toasts are in place.
func ToastDeliveryReady() bool {
	return toastDeliveryReady()
}

// ProtocolTargetsTray reports whether a registered protocol command launches
// PortCrest-Tray.exe rather than Setup or another binary.
func ProtocolTargetsTray(command string) bool {
	lower := strings.ToLower(strings.TrimSpace(command))
	if lower == "" || !strings.Contains(command, "%1") {
		return false
	}
	if strings.Contains(lower, "portcrest-setup.exe") {
		return false
	}
	return strings.Contains(lower, "portcrest-tray.exe")
}
