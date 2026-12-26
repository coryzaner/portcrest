//go:build !windows

package patch

func InstallOSUpdates(kbs []string) ([]map[string]any, bool, error) {
	return nil, false, nil
}
