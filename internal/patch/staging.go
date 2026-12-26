package patch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func StageInstaller(stagingDir, storedName string, data []byte, expectedSHA string) (string, error) {
	name, err := ValidateStoredName(storedName)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(stagingDir) == "" {
		return "", fmt.Errorf("the installer staging directory is required")
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return "", err
	}
	if err := restrictStagingDir(stagingDir); err != nil {
		return "", err
	}
	path := filepath.Join(stagingDir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	written, err := os.ReadFile(path)
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := VerifySHA256(written, expectedSHA); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func ValidateInstallerPath(path, stagingDir, storedName string) error {
	name, err := ValidateStoredName(storedName)
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	root := filepath.Clean(stagingDir)
	if clean != filepath.Join(root, name) {
		return fmt.Errorf("that installer path was rejected")
	}
	if strings.Contains(clean, "..") {
		return fmt.Errorf("that installer path was rejected")
	}
	return nil
}
