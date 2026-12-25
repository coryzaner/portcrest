package main

import (
	"flag"
	"fmt"
	"strings"

	"usbcontrol.dev/agent/internal/agent"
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
	return agent.AuthorizeStop(*data, *pin)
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
