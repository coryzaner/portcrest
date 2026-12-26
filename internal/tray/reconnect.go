package tray

import (
	"time"

	"usbcontrol.dev/agent/internal/brand"
)

const (
	minBackoff = 2 * time.Second
	maxBackoff = 30 * time.Second
	// ReconnectBannerAfter is the number of consecutive failed pipe polls
	// required before the tray shows the amber reconnecting banner.
	ReconnectBannerAfter = 3
)

// ReconnectState tracks consecutive IPC poll failures so a single hiccup
// does not flash the reconnecting banner.
type ReconnectState struct {
	Failures int
}

// Observe records one poll result and reports whether the reconnect banner should show.
func (s *ReconnectState) Observe(ok bool) bool {
	if s == nil {
		return false
	}
	if ok {
		s.Failures = 0
		return false
	}
	s.Failures++
	return s.Failures >= ReconnectBannerAfter
}

// NextBackoff grows the wait after a failed IPC poll and caps it so the tray
// keeps retrying without spinning.
func NextBackoff(prev time.Duration) time.Duration {
	if prev < minBackoff {
		return minBackoff
	}
	next := prev * 2
	if next > maxBackoff {
		return maxBackoff
	}
	return next
}

// OfflineView is the persistent tray state while the service pipe is down.
func OfflineView(console string, connecting bool) View {
	version := brand.Load().Version
	mode := "Service offline"
	tooltip := "PortCrest " + version + " · Service offline"
	detail := "PortCrest " + version + ". The PortCrest agent service is not reachable over local IPC. The tray stays open and reconnects automatically."
	if connecting {
		mode = "Connecting..."
		tooltip = "PortCrest " + version + " · Connecting..."
		detail = "PortCrest " + version + ". Connecting to the PortCrest agent service. USB status will appear when the service answers."
	}
	return View{
		Connected:     false,
		Mode:          mode,
		Tooltip:       tooltip,
		Detail:        detail,
		Console:       console,
		Enrollment:    "Unknown",
		SyncStatus:    mode,
		LastSyncLabel: "Unavailable",
	}
}
