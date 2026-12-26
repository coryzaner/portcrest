//go:build !windows

package tray

func ShowBlockedToast(title, body string) error {
	return errToastUnsupported
}

type toastError string

func (e toastError) Error() string { return string(e) }

const errToastUnsupported = toastError("native toast notifications are available on Windows")
