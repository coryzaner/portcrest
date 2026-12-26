//go:build windows

package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/logfile"
)

var serviceStderr *os.File

func redirectServiceStderr(dataDir string) {
	path := logfile.AgentStderrPath(dataDir)
	_ = logfile.RotateIfLarger(path, logfile.DefaultMaxBytes, logfile.DefaultKeep)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	serviceStderr = file
	os.Stderr = file
	_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(file.Fd()))
}
