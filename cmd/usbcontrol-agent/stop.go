package main

import (
	"flag"
	"fmt"
	"strings"

	"usbcontrol.dev/agent/internal/agent"
	"usbcontrol.dev/agent/internal/ipc"
)

func authorizeStop(args []string) error {
	flags := flag.NewFlagSet("authorize-stop", flag.ContinueOnError)
	data := flags.String("data", "data/agent", "state directory")
	pin := flags.String("pin", "", "uninstall protection PIN")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*data) == "" {
		return fmt.Errorf("authorize-stop needs --data")
	}
	state, err := agent.Load(*data)
	if err != nil {
		return err
	}
	if strings.TrimSpace(state.UninstallPINHash) == "" {
		return agent.AuthorizeStop(*data, *pin)
	}
	_, err = ipc.Call("", ipc.Request{Op: "authorize-stop", PIN: *pin})
	if err != nil {
		return fmt.Errorf("the uninstall PIN must be verified by the running agent: %w", err)
	}
	return nil
}

func dataDirFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		item := args[i]
		if item == "--data" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(item, "--data=") {
			return strings.TrimPrefix(item, "--data=")
		}
	}
	return "data/agent"
}
