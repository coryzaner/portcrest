//go:build !windows

package client

import "os"

func sealDeviceSecret(plain []byte) ([]byte, error) { return plain, nil }
func openDeviceSecret(raw []byte) ([]byte, error)  { return raw, nil }
func protectDevicePath(path string) error {
	return os.Chmod(path, 0o600)
}
