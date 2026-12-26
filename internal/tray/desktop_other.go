//go:build !windows

package tray

func registerDesktopIntegration() error { return nil }

func toastDeliveryReady() bool { return false }
