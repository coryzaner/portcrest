//go:build !windows

package agent

import "usbcontrol.dev/agent/internal/client"

func applyDownloadedUpdate(dataDir, stage string, manifest client.UpdateManifest) error {
	_ = dataDir
	_ = stage
	_ = manifest
	return nil
}

func ApplyPendingUpdate(installDir, dataDir, stage, version, agentSHA256, traySHA256 string) error {
	if err := ReverifyStagedBinaries(dataDir, stage, agentSHA256, traySHA256); err != nil {
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "failed", Error: err.Error(), TargetVersion: version})
		return err
	}
	if err := SwapInstalledBinaries(installDir, stage); err != nil {
		_ = RestorePreviousBinaries(installDir)
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "rolled_back", Error: err.Error(), TargetVersion: version})
		return err
	}
	ClearUpdateGuard(dataDir)
	return SaveUpdateStatus(dataDir, UpdateStatus{AgentVersion: version, TrayVersion: version, TargetVersion: version, Status: "succeeded"})
}
