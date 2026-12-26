//go:build !windows

package tray

func registerDesktopIntegrationFor(string) error { return nil }

func toastDeliveryReady() bool { return false }
