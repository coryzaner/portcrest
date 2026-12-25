package platform

import "sync"

type seenDevice struct {
	decision string
}

var (
	seenMu sync.Mutex
	seen   = map[string]seenDevice{}
)

func deviceKey(event Event) string {
	return event.Device.VendorID + ":" + event.Device.ProductID + ":" + event.Device.Serial + ":" + event.Device.Class
}

// EventsOnChange keeps the last decision for each connected device and emits
// mount, block, or removal events only when the set or the decision changes.
func EventsOnChange(events []Event) []Event {
	seenMu.Lock()
	defer seenMu.Unlock()
	next := map[string]seenDevice{}
	var out []Event
	for _, event := range events {
		key := deviceKey(event)
		next[key] = seenDevice{decision: event.Decision}
		prev, ok := seen[key]
		if !ok || prev.decision != event.Decision {
			out = append(out, event)
		}
	}
	for key, prev := range seen {
		if _, ok := next[key]; ok {
			continue
		}
		out = append(out, Event{Type: "device.removed", Decision: prev.decision, Detail: "Device removed"})
	}
	seen = next
	return out
}

func ResetSeenDevices() {
	seenMu.Lock()
	seen = map[string]seenDevice{}
	seenMu.Unlock()
}
