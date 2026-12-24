//go:build !windows

package main

import (
	"fmt"
	"os"
)

func runTray() {
	fmt.Fprintln(os.Stderr, "The PortCrest tray companion runs on Windows.")
	os.Exit(1)
}
