package tray

import (
	"strings"

	"usbcontrol.dev/agent/internal/ipc"
)

const unenrolledError = "This computer is not enrolled."

// ResolvePoll keeps the last good enrolled view across transient IPC errors.
// The tray only switches to Not enrolled when the service explicitly says so.
func ResolvePoll(prev View, resp ipc.Response, err error, console string) View {
	if err == nil && resp.OK {
		return FromResponse(resp, nil, console)
	}
	if confirmedUnenrolled(resp, err) {
		view := FromResponse(ipc.Response{OK: true, Hostname: resp.Hostname, ConsoleURL: firstNonEmpty(resp.ConsoleURL, console)}, nil, console)
		view.Enrolled = false
		view.Enrollment = "Not enrolled"
		view.Endpoint = ""
		view.Mode = "Not enrolled"
		view.Connected = true
		return view
	}
	if prev.Connected && prev.Enrolled {
		held := prev
		held.Reconnecting = true
		if console != "" {
			held.Console = console
		}
		return held
	}
	return FromResponse(resp, err, console)
}

func confirmedUnenrolled(resp ipc.Response, err error) bool {
	if strings.TrimSpace(resp.Error) == unenrolledError {
		return true
	}
	if err != nil && strings.TrimSpace(err.Error()) == unenrolledError {
		return true
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
