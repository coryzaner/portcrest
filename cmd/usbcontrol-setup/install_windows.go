//go:build windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"usbcontrol.dev/agent/internal/agent"
	"usbcontrol.dev/agent/internal/brand"
	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/platform"
	"usbcontrol.dev/agent/internal/policy"
)

const (
	installDirName = "USB Control"
	serviceName    = "usbcontrol-agent"
	trayRunValue   = "PortCrestTray"
)

func installAndEnroll(cfg setupConfig) string {
	if cfg.Expired {
		return "This download's enrollment token has expired. Download PortCrest Setup again from the console."
	}
	enrollURL, agentURL, err := enrollmentURL(cfg.Server)
	if err != nil {
		return err.Error()
	}
	pem, err := loadPublicCA(cfg.CAFile)
	if err != nil {
		return err.Error()
	}
	programFiles := os.Getenv("ProgramFiles")
	programData := os.Getenv("ProgramData")
	if programFiles == "" || programData == "" {
		return "Program Files or ProgramData is unavailable."
	}
	installDir := filepath.Join(programFiles, installDirName)
	dataDir := filepath.Join(programData, installDirName)
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return "Cannot create the install directory: " + err.Error()
	}
	if err := protectDir(dataDir); err != nil {
		return err.Error()
	}
	agentPath := filepath.Join(installDir, "usbcontrol-agent.exe")
	trayPath := filepath.Join(installDir, "PortCrest-Tray.exe")
	if err := writeEmbedded("payload/usbcontrol-agent.exe", agentPath); err != nil {
		return "This setup package does not include the agent binary. Rebuild PortCrest Setup."
	}
	if err := writeEmbedded("payload/PortCrest-Tray.exe", trayPath); err != nil {
		return "This setup package does not include the tray companion. Rebuild PortCrest Setup."
	}
	caCopy := filepath.Join(dataDir, "ca.crt")
	if err := os.WriteFile(caCopy, pem, 0600); err != nil {
		return "Could not save trusted CA."
	}
	if _, err := agent.Load(dataDir); err != nil {
		host, _ := os.Hostname()
		enrolled, err := (&client.Client{Server: enrollURL, Token: cfg.Token, CAFile: caCopy}).Enroll(host, runtime.GOOS, runtime.GOARCH, brand.Load().Version)
		if err != nil {
			return "Enrollment failed: " + err.Error() + "\r\nNo enforcement was enabled."
		}
		st := agent.State{Server: agentURL, Token: enrolled.Token, EndpointID: enrolled.EndpointID, SigningKey: enrolled.SigningKey, CertPEM: enrolled.CertPEM, KeyPEM: enrolled.KeyPEM, CAPEM: enrolled.CAPEM, CAFile: caCopy, Policy: enrolled.Policy, Grants: enrolled.Grants}
		if err := agent.Save(dataDir, st); err != nil {
			return "Server enrolled this computer, but local state could not be saved. Do not reuse the token; contact your administrator."
		}
	}
	if err := agent.SaveRuntime(dataDir, agent.Runtime{DryRun: true, ConsoleURL: cfg.Console}); err != nil {
		return "Could not save local runtime status."
	}
	if cfg.Console != "" {
		raw, _ := json.Marshal(map[string]string{"consoleUrl": cfg.Console})
		_ = os.WriteFile(filepath.Join(dataDir, "tray.json"), raw, 0644)
	}
	if err := installService(agentPath, agentURL, caCopy, dataDir, cfg.Console); err != nil {
		return "Enrolled, but the agent service could not be installed: " + err.Error()
	}
	if err := registerTray(trayPath); err != nil {
		return "The agent service is installed, but the tray companion could not be registered: " + err.Error()
	}
	if err := startTrayInteractive(trayPath); err != nil {
		_ = exec.Command(trayPath).Start()
	}
	st, err := agent.Load(dataDir)
	if err != nil {
		return "Installed, but enrollment state could not be re-read."
	}
	remote := &client.Client{Server: st.Server, Token: st.Token, CAFile: st.CAFile, CAPEM: st.CAPEM, CertPEM: st.CertPEM, KeyPEM: st.KeyPEM}
	pinned, err := base64.StdEncoding.DecodeString(st.SigningKey)
	if err != nil || len(pinned) != 32 {
		return fmt.Sprintf("SUCCESS: endpoint %s enrolled and the tray companion was registered. USB enforcement stays in dry-run.", st.EndpointID)
	}
	bundle, err := remote.PolicyFor(nil, pinned)
	if err != nil {
		return "Enrolled and service started; policy verification failed: " + err.Error()
	}
	enforcer, err := platform.New("", platform.Options{DryRun: true})
	if err != nil {
		return "Enrolled; cannot initialize inventory: " + err.Error()
	}
	devices, err := enforcer.Scan()
	if err != nil {
		return "Enrolled; inventory read failed: " + err.Error()
	}
	inventory := make([]policy.Device, 0, len(devices))
	for _, d := range devices {
		inventory = append(inventory, policy.Device{VendorID: d.VendorID, ProductID: d.ProductID, Serial: d.Serial, Class: d.Class, Name: d.Name, Encrypted: d.Encrypted, Baseline: d.Baseline})
	}
	_ = remote.Inventory(inventory)
	_ = remote.Heartbeat(brand.Load().Version, "", nil, false, nil)
	st.Policy = bundle.Policy
	st.Grants = bundle.Grants
	st.Token = remote.Token
	_ = agent.Save(dataDir, st)
	return fmt.Sprintf("SUCCESS: endpoint %s enrolled; service and tray companion installed; %d devices reported. USB enforcement stays in dry-run.", st.EndpointID, len(inventory))
}

func loadPublicCA(caFile string) ([]byte, error) {
	var pem []byte
	var err error
	if caFile == "" && defaultCA != "" {
		pem, err = base64.StdEncoding.DecodeString(defaultCA)
	} else {
		caFile, err = filepath.Abs(caFile)
		if err == nil {
			pem, err = os.ReadFile(caFile)
		}
	}
	if err != nil || !strings.Contains(string(pem), "-----BEGIN CERTIFICATE-----") || strings.Contains(string(pem), "PRIVATE KEY") || len(pem) > 262144 {
		return nil, fmt.Errorf("select a readable public PEM CA certificate supplied by your administrator")
	}
	return pem, nil
}

func writeEmbedded(name, dest string) error {
	raw, err := payloadFS.ReadFile(name)
	if err != nil || len(raw) < 64 {
		return fmt.Errorf("missing embedded file")
	}
	return os.WriteFile(dest, raw, 0755)
}

func protectDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("cannot create protected state: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("cannot protect the data directory: %w", err)
	}
	return nil
}

func installService(agentPath, server, caFile, dataDir, console string) error {
	bin := fmt.Sprintf(`"%s" service --server %s --ca "%s" --data "%s" --dry-run`, agentPath, server, caFile, dataDir)
	if console != "" {
		bin += fmt.Sprintf(` --console "%s"`, console)
	}
	_ = exec.Command("sc.exe", "stop", serviceName).Run()
	create := exec.Command("sc.exe", "create", serviceName, "binPath=", bin, "start=", "auto", "DisplayName=", "PortCrest USB Control")
	if out, err := create.CombinedOutput(); err != nil {
		config := exec.Command("sc.exe", "config", serviceName, "binPath=", bin, "start=", "auto")
		if out2, err2 := config.CombinedOutput(); err2 != nil {
			return fmt.Errorf("%s %s", strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	_ = exec.Command("sc.exe", "failure", serviceName, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000").Run()
	if out, err := exec.Command("sc.exe", "start", serviceName).CombinedOutput(); err != nil && !strings.Contains(strings.ToLower(string(out)), "already") {
		time.Sleep(time.Second)
		if out2, err2 := exec.Command("sc.exe", "start", serviceName).CombinedOutput(); err2 != nil && !strings.Contains(strings.ToLower(string(out2)), "running") {
			return fmt.Errorf("%s", strings.TrimSpace(string(out2)))
		}
	}
	return nil
}

func registerTray(trayPath string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetStringValue(trayRunValue, `"`+trayPath+`"`); err != nil {
		return err
	}
	task := exec.Command("schtasks.exe", "/Create", "/TN", "PortCrestTray", "/SC", "ONLOGON", "/RL", "LIMITED", "/F", "/IT", "/TR", `"`+trayPath+`"`)
	_ = task.Run()
	return nil
}
