package tray

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"usbcontrol.dev/agent/internal/ipc"
	"usbcontrol.dev/agent/internal/usbids"
)

const defaultToastCooldown = 45 * time.Second

// ToastGate rate-limits blocked-USB notifications per device so composite or
// flapping hardware cannot spam the Action Center.
type ToastGate struct {
	mu       sync.Mutex
	cooldown time.Duration
	last     map[string]time.Time
	seen     map[string]struct{}
}

func NewToastGate(cooldown time.Duration) *ToastGate {
	if cooldown <= 0 {
		cooldown = defaultToastCooldown
	}
	return &ToastGate{cooldown: cooldown, last: map[string]time.Time{}, seen: map[string]struct{}{}}
}

func DeviceToastKey(event ipc.TrayEvent) string {
	return strings.ToLower(strings.TrimSpace(event.VendorID) + ":" + strings.TrimSpace(event.ProductID) + ":" + strings.TrimSpace(event.Serial) + ":" + strings.TrimSpace(event.Class))
}

func (g *ToastGate) Allow(event ipc.TrayEvent, now time.Time) bool {
	if g == nil {
		return true
	}
	key := DeviceToastKey(event)
	eventID := BlockKey(event)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, notified := g.seen[eventID]; notified {
		return false
	}
	if previous, ok := g.last[key]; ok && now.Sub(previous) < g.cooldown {
		return false
	}
	g.last[key] = now
	g.seen[eventID] = struct{}{}
	if len(g.seen) > 256 {
		g.seen = map[string]struct{}{eventID: {}}
	}
	return true
}

func FriendlyEventName(event ipc.TrayEvent) string {
	return usbids.FriendlyName(event.VendorID, event.ProductID, event.Name)
}

func MenuPosture(dryRun bool, posture string) string {
	posture = strings.TrimSpace(posture)
	if dryRun {
		if posture == "" {
			posture = "Block"
		}
		return "Posture: " + posture + " (Dry-Run)"
	}
	return "Posture: Enforce"
}

func MenuSync(online bool, syncStatus string, lastSync, now time.Time, queuedEvents, queuedRequests int) string {
	queued := queuedEvents + queuedRequests
	if !online || strings.Contains(strings.ToLower(syncStatus), "offline") {
		if queued > 0 {
			return fmt.Sprintf("Offline · %d queued", queued)
		}
		return "Offline · 0 queued"
	}
	if lastSync.IsZero() {
		if queued > 0 {
			return fmt.Sprintf("Synced · %d queued", queued)
		}
		return "Synced"
	}
	age := now.Sub(lastSync)
	if age < 0 {
		age = 0
	}
	label := "Synced · just now"
	switch {
	case age < 5*time.Second:
		label = "Synced · just now"
	case age < time.Minute:
		label = fmt.Sprintf("Synced · %ds ago", int(age.Seconds()))
	case age < time.Hour:
		label = fmt.Sprintf("Synced · %dm ago", int(age.Minutes()))
	default:
		label = fmt.Sprintf("Synced · %dh ago", int(age.Hours()))
	}
	if queued > 0 {
		return fmt.Sprintf("%s · %d queued", label, queued)
	}
	return label
}
