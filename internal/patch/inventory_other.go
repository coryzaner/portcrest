//go:build !windows

package patch

func collectApps() []InstalledApp { return nil }

func collectOSUpdates() ([]OSUpdate, bool) { return nil, false }
