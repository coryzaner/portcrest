package tray

import "strings"

// RestartResult is the status returned to the tray window after a restart action.
type RestartResult struct {
	OK     bool
	Detail string
	Error  string
}

// RestartHooks are the Windows operations used to bounce the agent service.
// Tests inject fakes so the sequence can be verified without a live service.
type RestartHooks struct {
	Elevated      func() bool
	Elevate       func() error
	Stop          func() error
	Start         func() error
	WaitRunning   func() error
	AuthorizeStop func(pin string) error
	Disable       func() error
}

// AppRestartHooks relaunch the tray process after releasing the single-instance lock.
type AppRestartHooks struct {
	ReleaseSingleton func()
	Relaunch         func() error
	Exit             func()
}

// RestartService stops and starts the agent service. It never disables enforcement.
// An unelevated caller must hand off to an elevated helper instead of stopping the service.
func RestartService(hooks RestartHooks, pin string) RestartResult {
	if hooks.Elevated != nil && !hooks.Elevated() {
		if hooks.Elevate == nil {
			return RestartResult{Error: "Restarting the PortCrest service needs administrator approval."}
		}
		if err := hooks.Elevate(); err != nil {
			return RestartResult{Error: "Administrator approval was not granted. The service was left running."}
		}
		return RestartResult{OK: true, Detail: "Waiting for administrator approval to restart the service."}
	}
	if strings.TrimSpace(pin) != "" && hooks.AuthorizeStop != nil {
		if err := hooks.AuthorizeStop(pin); err != nil {
			return RestartResult{Error: err.Error()}
		}
	}
	var stopErr error
	if hooks.Stop != nil {
		stopErr = hooks.Stop()
	}
	if hooks.Start == nil {
		return RestartResult{Error: "The service start action is not available."}
	}
	if err := hooks.Start(); err != nil {
		if stopErr != nil {
			return RestartResult{Error: "The service did not restart: " + stopErr.Error() + "; " + err.Error()}
		}
		return RestartResult{Error: "The service stopped but did not start again: " + err.Error()}
	}
	if hooks.WaitRunning != nil {
		if err := hooks.WaitRunning(); err != nil {
			return RestartResult{Error: "The service was started but did not become ready: " + err.Error()}
		}
	}
	if stopErr != nil {
		return RestartResult{Error: "The service was started again after a stop error: " + stopErr.Error()}
	}
	return RestartResult{OK: true, Detail: "PortCrest service restarted."}
}

// RestartApp releases the tray mutex, launches a new tray process, and exits this one.
func RestartApp(hooks AppRestartHooks) RestartResult {
	if hooks.ReleaseSingleton != nil {
		hooks.ReleaseSingleton()
	}
	if hooks.Relaunch == nil {
		return RestartResult{Error: "The tray application could not be relaunched."}
	}
	if err := hooks.Relaunch(); err != nil {
		return RestartResult{Error: "The tray application did not restart: " + err.Error()}
	}
	if hooks.Exit != nil {
		hooks.Exit()
	}
	return RestartResult{OK: true, Detail: "PortCrest application restarting."}
}
