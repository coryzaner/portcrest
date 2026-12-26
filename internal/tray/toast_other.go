//go:build !windows

package tray

import "usbcontrol.dev/agent/internal/ipc"

func ShowBlockedToast(title, body string, event ipc.TrayEvent) error {
	_ = title
	_ = body
	_ = event
	return errToastUnsupported
}

type toastError string

func (e toastError) Error() string { return string(e) }

const errToastUnsupported = toastError("native toast notifications are available on Windows")
