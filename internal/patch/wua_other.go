//go:build !windows

package patch

func InstallOSUpdates(kbs []string) ([]map[string]any, bool, error) {
	_ = FilterOSUpdates(nil, kbs)
	return nil, false, nil
}
