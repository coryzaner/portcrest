package agent

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"usbcontrol.dev/agent/internal/client"
)

const (
	spoolMaxBytes  = 10 << 20
	spoolMaxEvents = 20000
)

// Spool is an append-only JSONL queue of events that have not been acknowledged.
// Rewrites go to a temp file and then rename, so a crash keeps the previous file.
type Spool struct {
	dir       string
	maxBytes  int
	maxEvents int
}

func OpenSpool(dir string) *Spool {
	return &Spool{dir: dir, maxBytes: spoolMaxBytes, maxEvents: spoolMaxEvents}
}

func (s *Spool) path() string { return filepath.Join(s.dir, "events.jsonl") }

func (s *Spool) counterPath() string { return filepath.Join(s.dir, "event.counter") }

// MintID returns endpoint + monotonic counter + random suffix. The counter survives restarts.
func (s *Spool) MintID(endpointID string) (string, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return "", err
	}
	next := 1
	if raw, err := os.ReadFile(s.counterPath()); err == nil {
		if n, conv := strconv.Atoi(strings.TrimSpace(string(raw))); conv == nil && n > 0 {
			next = n + 1
		}
	}
	if err := writeAtomic(s.counterPath(), []byte(strconv.Itoa(next)), 0o600); err != nil {
		return "", err
	}
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	endpoint := strings.TrimSpace(endpointID)
	if endpoint == "" {
		endpoint = "endpoint"
	}
	if len(endpoint) > 40 {
		endpoint = endpoint[:40]
	}
	return fmt.Sprintf("%s-%d-%s", endpoint, next, hex.EncodeToString(buf)), nil
}

type spoolLine struct {
	Event client.Event `json:"event"`
}

// Append adds events and, when the spool is over its cap, drops the oldest.
// The dropped count is also recorded as telemetry.spool_overflow when it is non-zero.
func (s *Spool) Append(events []client.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	lines, err := s.read()
	if err != nil {
		return 0, err
	}
	for _, event := range events {
		raw, err := json.Marshal(spoolLine{Event: event})
		if err != nil {
			return 0, err
		}
		lines = append(lines, raw)
	}
	dropped := 0
	for over(lines, s.maxBytes, s.maxEvents) && len(lines) > 0 {
		lines = lines[1:]
		dropped++
	}
	if dropped > 0 {
		id := "spool-overflow"
		if minted, err := s.MintID("spool"); err == nil {
			id = minted
		}
		raw, _ := json.Marshal(spoolLine{Event: client.Event{
			ClientEventID: id,
			Type:          "telemetry.spool_overflow",
			Decision:      "audit",
			Detail:        fmt.Sprintf("dropped %d", dropped),
		}})
		lines = append(lines, raw)
		for over(lines, s.maxBytes, s.maxEvents) && len(lines) > 1 {
			lines = lines[1:]
		}
	}
	return dropped, s.write(lines)
}

func (s *Spool) Pending(limit int) ([]client.Event, error) {
	lines, err := s.read()
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > len(lines) {
		limit = len(lines)
	}
	out := make([]client.Event, 0, limit)
	for _, line := range lines[:limit] {
		var row spoolLine
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		out = append(out, row.Event)
	}
	return out, nil
}

// Ack removes acknowledged client event ids. Unknown ids are ignored.
func (s *Spool) Ack(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	want := map[string]bool{}
	for _, id := range ids {
		if id != "" {
			want[id] = true
		}
	}
	lines, err := s.read()
	if err != nil {
		return err
	}
	kept := make([][]byte, 0, len(lines))
	for _, line := range lines {
		var row spoolLine
		if err := json.Unmarshal(line, &row); err == nil && want[row.Event.ClientEventID] {
			continue
		}
		kept = append(kept, line)
	}
	return s.write(kept)
}

func (s *Spool) read() ([][]byte, error) {
	file, err := os.Open(s.path())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()
	var lines [][]byte
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		lines = append(lines, line)
	}
	return lines, scanner.Err()
}

func (s *Spool) write(lines [][]byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	var body []byte
	for _, line := range lines {
		body = append(body, line...)
		body = append(body, '\n')
	}
	return writeAtomic(s.path(), body, 0o600)
}

func over(lines [][]byte, maxBytes, maxEvents int) bool {
	if maxEvents > 0 && len(lines) > maxEvents {
		return true
	}
	if maxBytes <= 0 {
		return false
	}
	total := 0
	for _, line := range lines {
		total += len(line) + 1
	}
	return total > maxBytes
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
