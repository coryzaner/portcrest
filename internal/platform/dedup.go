package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type seenDevice struct {
	Decision string `json:"decision"`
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
		next[key] = seenDevice{Decision: event.Decision}
		prev, ok := seen[key]
		if !ok || prev.Decision != event.Decision {
			out = append(out, event)
		}
	}
	for key, prev := range seen {
		if _, ok := next[key]; ok {
			continue
		}
		out = append(out, Event{Type: "device.removed", Decision: prev.Decision, Detail: "Device removed"})
	}
	seen = next
	return out
}

func ResetSeenDevices() {
	seenMu.Lock()
	seen = map[string]seenDevice{}
	seenMu.Unlock()
}

// LoadSeenDevices restores the event dedupe cache so a service restart does not
// re-emit the same USB decisions.
func LoadSeenDevices(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var loaded map[string]seenDevice
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if loaded == nil {
		loaded = map[string]seenDevice{}
	}
	seenMu.Lock()
	seen = loaded
	seenMu.Unlock()
	return nil
}

// SaveSeenDevices writes the dedupe cache atomically.
func SaveSeenDevices(path string) error {
	seenMu.Lock()
	snapshot := make(map[string]seenDevice, len(seen))
	for key, value := range seen {
		snapshot[key] = value
	}
	seenMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}
