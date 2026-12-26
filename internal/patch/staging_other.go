//go:build !windows

package patch

func restrictStagingDir(dir string) error {
	return nil
}
