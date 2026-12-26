//go:build !windows

package agent

import "os/exec"

func hidePatchInventoryWindow(cmd *exec.Cmd) {}
