package main

import (
	"errors"
	"fmt"
	"strings"
)

var errMissingPayload = errors.New("missing embedded file")

func payloadReady(raw []byte, err error) error {
	if err != nil || len(raw) < 64 {
		return errMissingPayload
	}
	return nil
}

func payloadInstallError(kind, dest string, err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errMissingPayload) {
		if kind == "tray" {
			return "This setup package does not include the tray companion. Rebuild PortCrest Setup."
		}
		return "This setup package does not include the agent binary. Rebuild PortCrest Setup."
	}
	target := dest
	if strings.TrimSpace(target) == "" {
		target = kind
	}
	return fmt.Sprintf("Could not write %s: %s", target, err.Error())
}
