package tray

// RegisterDesktopIntegration prepares unpackaged Windows toast delivery.
// On non-Windows platforms it is a no-op.
func RegisterDesktopIntegration() error {
	return registerDesktopIntegration()
}

// ToastDeliveryReady reports whether the Start Menu shortcut and protocol
// handler needed for unpackaged WinRT toasts are in place.
func ToastDeliveryReady() bool {
	return toastDeliveryReady()
}
