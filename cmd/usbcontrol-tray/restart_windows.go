//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/tray"
)

const agentServiceName = "usbcontrol-agent"

func restartServiceFromTray(pin string) tray.RestartResult {
	return tray.RestartService(tray.RestartHooks{
		Elevated:      processElevated,
		Elevate:       elevateRestartService,
		Stop:          stopAgentService,
		Start:         startAgentService,
		WaitRunning:   waitAgentService,
		AuthorizeStop: authorizeServiceStop(pin),
	}, pin)
}

func restartAppFromTray() tray.RestartResult {
	return tray.RestartApp(tray.AppRestartHooks{
		ReleaseSingleton: releaseTrayMutex,
		Relaunch:         relaunchTrayProcess,
		Exit:             quitTrayProcess,
	})
}

func processElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func elevateRestartService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString("--restart-service")
	ret, _, callErr := shell32.NewProc("ShellExecuteW").Call(hwnd, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(args)), 0, 1)
	if ret <= 32 {
		if callErr != nil {
			return callErr
		}
		return fmt.Errorf("elevation was refused")
	}
	return nil
}

func authorizeServiceStop(pin string) func(string) error {
	return func(value string) error {
		if strings.TrimSpace(value) == "" {
			value = pin
		}
		if strings.TrimSpace(value) == "" {
			return nil
		}
		resp, err := ipc.Call("", ipc.Request{Op: "authorize-stop", PIN: value})
		if err != nil {
			return err
		}
		if !resp.OK {
			if resp.Error != "" {
				return fmt.Errorf("%s", resp.Error)
			}
			return fmt.Errorf("the uninstall PIN was rejected")
		}
		return nil
	}
}

func stopAgentService() error {
	_ = exec.Command("sc.exe", "stop", agentServiceName).Run()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("sc.exe", "query", agentServiceName).CombinedOutput()
		text := strings.ToLower(string(out))
		if err != nil || strings.Contains(text, "stopped") {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("the agent service did not stop")
}

func startAgentService() error {
	if out, err := exec.Command("sc.exe", "start", agentServiceName).CombinedOutput(); err != nil && !strings.Contains(strings.ToLower(string(out)), "running") {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func waitAgentService() error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("sc.exe", "query", agentServiceName).CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "running") {
			return nil
		}
		time.Sleep(400 * time.Millisecond)
	}
	return fmt.Errorf("the agent service did not become ready")
}

func releaseTrayMutex() {
	if trayMutex != 0 {
		_ = windows.CloseHandle(windows.Handle(trayMutex))
		trayMutex = 0
	}
}

func relaunchTrayProcess() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe)
	cmd.Dir = filepath.Dir(exe)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Start()
}

func quitTrayProcess() {
	nid.flags = nifMessage
	call(shell32, "Shell_NotifyIconW", nimDelete, uintptr(unsafe.Pointer(&nid)))
	if hwnd != 0 {
		call(user32, "PostMessageW", hwnd, wmClose, 0, 0)
	}
	call(user32, "PostQuitMessage", 0)
}

func wantsRestartService() bool {
	for _, arg := range os.Args[1:] {
		if strings.EqualFold(strings.TrimSpace(arg), "--restart-service") {
			return true
		}
	}
	return false
}

func runRestartServiceHelper() {
	result := tray.RestartService(tray.RestartHooks{
		Elevated:    func() bool { return true },
		Stop:        stopAgentService,
		Start:       startAgentService,
		WaitRunning: waitAgentService,
	}, "")
	if !result.OK {
		call(user32, "MessageBoxW", 0, uintptr(unsafe.Pointer(w(result.Error))), uintptr(unsafe.Pointer(w("PortCrest"))), 0x10)
		os.Exit(1)
	}
}
