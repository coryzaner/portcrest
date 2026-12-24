package main

import (
	"flag"
	"os"
	"strings"
	"time"

	"usbcontrol.dev/agent/internal/setupcfg"
)

var defaultGateway, defaultCA string // Optional public deployment settings, never tokens.

type setupConfig struct {
	Server   string
	Token    string
	CAFile   string
	Console  string
	Silent   bool
	FromFile bool
	Expired  bool
}

func loadSetupConfig(args []string) setupConfig {
	flags := flag.NewFlagSet("PortCrest-Setup", flag.ContinueOnError)
	server := flags.String("server", "", "enrollment gateway URL")
	token := flags.String("token", "", "one-time enrollment token")
	ca := flags.String("ca", "", "public CA certificate file")
	console := flags.String("console", "", "console URL for the tray companion")
	silent := flags.Bool("silent", false, "install without showing the wizard when configuration is complete")
	_ = flags.Parse(args)

	cfg := setupConfig{Server: strings.TrimSpace(*server), Token: strings.TrimSpace(*token), CAFile: strings.TrimSpace(*ca), Console: strings.TrimSpace(*console), Silent: *silent}
	if exe, err := os.Executable(); err == nil {
		if raw, err := os.ReadFile(exe); err == nil {
			if payload, ok := setupcfg.Parse(raw); ok {
				cfg.FromFile = true
				if cfg.Token == "" {
					cfg.Token = payload.Token
				}
				if cfg.Server == "" {
					cfg.Server = payload.Gateway
				}
				if cfg.Console == "" {
					cfg.Console = payload.Console
				}
				cfg.Expired = payload.Expired(time.Now())
			}
		}
	}
	if cfg.Server == "" {
		cfg.Server = defaultGateway
	}
	return cfg
}

func (c setupConfig) ready() bool {
	return c.Server != "" && c.Token != "" && !c.Expired && (c.CAFile != "" || defaultCA != "")
}
