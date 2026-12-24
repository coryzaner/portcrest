//go:build !linux && !windows

package platform

import "usbcontrol.dev/agent/internal/policy"

func ReadSessions() []policy.AccessUser { return nil }
