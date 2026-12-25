//go:build windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/client"
)

func applyDownloadedUpdate(dataDir, stage string, manifest client.UpdateManifest) error {
	if err := ReverifyStagedBinaries(dataDir, stage, manifest.Binaries.Agent.SHA256, manifest.Binaries.Tray.SHA256); err != nil {
		return err
	}
	installDir := windowsInstallDir()
	helper := filepath.Join(stage, "usbcontrol-agent.exe")
	if err := ReverifyStagedFile(helper, manifest.Binaries.Agent.SHA256); err != nil {
		return err
	}
	cmd := exec.Command(helper, "apply-update", "--install", installDir, "--data", dataDir, "--stage", stage, "--version", manifest.TargetVersion, "--agent-sha256", manifest.Binaries.Agent.SHA256, "--tray-sha256", manifest.Binaries.Tray.SHA256)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	return nil
}

func ApplyPendingUpdate(installDir, dataDir, stage, version, agentSHA256, traySHA256 string) error {
	if err := ReverifyStagedBinaries(dataDir, stage, agentSHA256, traySHA256); err != nil {
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "failed", Error: err.Error(), TargetVersion: version})
		return err
	}
	stopTray()
	if err := SwapInstalledBinaries(installDir, stage); err != nil {
		_ = RestorePreviousBinaries(installDir)
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "failed", Error: err.Error(), TargetVersion: version})
		return err
	}
	if err := restartAgentService(); err != nil {
		_ = RestorePreviousBinaries(installDir)
		_ = restartAgentService()
		_ = relaunchTray(filepath.Join(installDir, "PortCrest-Tray.exe"))
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "rolled_back", Error: err.Error(), TargetVersion: version, AgentVersion: version})
		return err
	}
	if err := waitForService(30 * time.Second); err != nil {
		_ = stopAgentService()
		_ = RestorePreviousBinaries(installDir)
		_ = restartAgentService()
		_ = relaunchTray(filepath.Join(installDir, "PortCrest-Tray.exe"))
		_ = SaveUpdateStatus(dataDir, UpdateStatus{Status: "rolled_back", Error: err.Error(), TargetVersion: version})
		return err
	}
	_ = relaunchTray(filepath.Join(installDir, "PortCrest-Tray.exe"))
	ClearUpdateGuard(dataDir)
	return SaveUpdateStatus(dataDir, UpdateStatus{AgentVersion: version, TrayVersion: version, TargetVersion: version, Status: "succeeded"})
}

func windowsInstallDir() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if strings.Contains(strings.ToLower(dir), "usb control") {
			return dir
		}
	}
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	return filepath.Join(programFiles, "USB Control")
}

func stopTray() {
	_ = exec.Command("taskkill.exe", "/IM", "PortCrest-Tray.exe", "/F").Run()
	time.Sleep(300 * time.Millisecond)
}

func stopAgentService() error {
	_ = exec.Command("sc.exe", "stop", "usbcontrol-agent").Run()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("sc.exe", "query", "usbcontrol-agent").CombinedOutput()
		text := strings.ToLower(string(out))
		if err != nil || strings.Contains(text, "stopped") {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("the agent service did not stop")
}

func restartAgentService() error {
	_ = stopAgentService()
	if out, err := exec.Command("sc.exe", "start", "usbcontrol-agent").CombinedOutput(); err != nil && !strings.Contains(strings.ToLower(string(out)), "running") {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func waitForService(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("sc.exe", "query", "usbcontrol-agent").CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "running") {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("the updated agent service did not become healthy")
}

func relaunchTray(trayPath string) error {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return fmt.Errorf("no interactive Windows session is available")
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return err
	}
	defer token.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(`"` + trayPath + `"`)
	if err != nil {
		return err
	}
	si := windows.StartupInfo{Desktop: desktop, Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_SHOWNORMAL}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NEW_PROCESS_GROUP)
	if err := windows.CreateProcessAsUser(token, nil, cmd, nil, nil, false, flags, env, nil, &si, &pi); err != nil {
		return exec.Command(trayPath).Start()
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}
