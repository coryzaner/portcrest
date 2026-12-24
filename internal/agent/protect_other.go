//go:build !windows

package agent

import "os"

func protectPath(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return os.Chmod(path, 0o700)
	}
	return os.Chmod(path, 0o600)
}

func sealSecret(plain []byte) ([]byte, error) { return plain, nil }

func openSecret(raw []byte) ([]byte, error) { return raw, nil }
