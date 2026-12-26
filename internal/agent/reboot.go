package agent

import (
	"os/exec"
	"runtime"

	"usbcontrol.dev/agent/internal/ipc"
)

func localRebootNow(dir string) ipc.Response {
	state := loadRebootStateRaw(dir)
	if !state.Required {
		return ipc.Response{OK: false, Error: "no patch reboot is pending"}
	}
	if runtime.GOOS == "windows" {
		_ = exec.Command("shutdown", "/r", "/t", "30", "/c", "PortCrest patch reboot").Start()
	}
	_ = saveRebootState(dir, rebootState{})
	return ipc.Response{OK: true, Detail: "Restart scheduled."}
}

func localRebootSnooze(dir string, req ipc.Request) ipc.Response {
	if err := snoozeReboot(dir, req.Hours); err != nil {
		return ipc.Response{OK: false, Error: err.Error()}
	}
	return ipc.Response{OK: true, Detail: "Restart snoozed."}
}
