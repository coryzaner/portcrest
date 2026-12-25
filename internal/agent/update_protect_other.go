//go:build !windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
)

func ensureProtectedUpdateTree(dataDir, stage string) error {
	if err := rejectReparseSegments(dataDir, stage); err != nil {
		return err
	}
	if _, err := os.Lstat(dataDir); err != nil {
		return fmt.Errorf("the protected data directory is unavailable: %w", err)
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return err
	}
	return verifyProtectedUpdateTree(dataDir, stage)
}

func verifyProtectedUpdateTree(dataDir, stage string) error {
	if err := rejectReparseSegments(dataDir, stage); err != nil {
		return err
	}
	for _, path := range []string{dataDir, filepath.Join(dataDir, "updates"), stage} {
		if err := protectPath(path); err != nil {
			return err
		}
		if err := rejectUpdateReparse(path); err != nil {
			return err
		}
	}
	return nil
}

func rejectUpdateReparse(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("update path %s is a symlink", path)
	}
	return nil
}

func rejectReparseSegments(root, leaf string) error {
	root = filepath.Clean(root)
	leaf = filepath.Clean(leaf)
	if err := rejectUpdateReparse(root); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, leaf)
	if err != nil {
		return err
	}
	if rel == ".." || (len(rel) >= 3 && rel[:3] == ".."+string(os.PathSeparator)) {
		return fmt.Errorf("the update staging path escaped the protected data directory")
	}
	current := root
	if rel == "." {
		return nil
	}
	for _, part := range splitPath(rel) {
		current = filepath.Join(current, part)
		if err := rejectUpdateReparse(current); err != nil {
			return err
		}
	}
	return nil
}
