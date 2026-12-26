//go:build !windows

package agent

import "os"

func replaceFile(tmp, dest string) error {
	return os.Rename(tmp, dest)
}
