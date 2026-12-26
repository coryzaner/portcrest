package agent

import (
	"os"
	"path/filepath"
	"sync"
)

var stateMu sync.RWMutex

// WriteAtomic writes body to path by creating a temp file in the same directory,
// syncing it, then replacing the destination. Readers never observe a partial file.
func WriteAtomic(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := replaceFile(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	return WriteAtomic(path, body, mode)
}
