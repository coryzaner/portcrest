package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/policy"
)

const (
	requestQueueMaxItems = 50
	requestQueueMaxBytes = 1 << 20
)

// QueuedRequest is an access request buffered while the gateway is unreachable.
type QueuedRequest struct {
	ClientRequestID string            `json:"clientRequestId"`
	Reason          string            `json:"reason"`
	Minutes         int               `json:"minutes"`
	Access          string            `json:"access"`
	Device          policy.Device     `json:"device"`
	User            policy.AccessUser `json:"user"`
	QueuedAt        string            `json:"queuedAt,omitempty"`
}

var requestQueueLocks sync.Map

func queueLock(dir string) *sync.Mutex {
	actual, _ := requestQueueLocks.LoadOrStore(dir, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

// RequestQueue is a bounded on-disk queue of exception requests.
type RequestQueue struct {
	dir      string
	maxItems int
	maxBytes int
}

func (q *RequestQueue) lock() *sync.Mutex { return queueLock(q.dir) }

func OpenRequestQueue(dir string) *RequestQueue {
	return &RequestQueue{dir: dir, maxItems: requestQueueMaxItems, maxBytes: requestQueueMaxBytes}
}

func (q *RequestQueue) path() string { return filepath.Join(q.dir, "requests.jsonl") }

func (q *RequestQueue) Enqueue(item QueuedRequest) error {
	mu := q.lock()
	mu.Lock()
	defer mu.Unlock()
	lines, err := q.read()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	lines = append(lines, raw)
	for q.over(lines) && len(lines) > 0 {
		lines = lines[1:]
	}
	return q.write(lines)
}

func (q *RequestQueue) Pending() ([]QueuedRequest, error) {
	mu := q.lock()
	mu.Lock()
	defer mu.Unlock()
	return q.pendingLocked()
}

func (q *RequestQueue) pendingLocked() ([]QueuedRequest, error) {
	lines, err := q.read()
	if err != nil {
		return nil, err
	}
	out := make([]QueuedRequest, 0, len(lines))
	for _, line := range lines {
		var item QueuedRequest
		if json.Unmarshal(line, &item) != nil {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func (q *RequestQueue) Depth() int {
	pending, err := q.Pending()
	if err != nil {
		return 0
	}
	return len(pending)
}

func (q *RequestQueue) Drop(clientRequestID string) error {
	mu := q.lock()
	mu.Lock()
	defer mu.Unlock()
	return q.dropLocked(clientRequestID)
}

func (q *RequestQueue) dropLocked(clientRequestID string) error {
	lines, err := q.read()
	if err != nil {
		return err
	}
	kept := make([][]byte, 0, len(lines))
	for _, line := range lines {
		var item QueuedRequest
		if json.Unmarshal(line, &item) == nil && item.ClientRequestID == clientRequestID {
			continue
		}
		kept = append(kept, line)
	}
	return q.write(kept)
}

func (q *RequestQueue) read() ([][]byte, error) {
	file, err := os.Open(q.path())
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
		if strings.TrimSpace(string(line)) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines, scanner.Err()
}

func (q *RequestQueue) write(lines [][]byte) error {
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return err
	}
	var body []byte
	for _, line := range lines {
		body = append(body, line...)
		body = append(body, '\n')
	}
	return WriteAtomic(q.path(), body, 0o600)
}

func (q *RequestQueue) over(lines [][]byte) bool {
	if q.maxItems > 0 && len(lines) > q.maxItems {
		return true
	}
	if q.maxBytes <= 0 {
		return false
	}
	total := 0
	for _, line := range lines {
		total += len(line) + 1
	}
	return total > q.maxBytes
}

func flushQueuedRequests(dir string, remote *client.Client) {
	if remote == nil {
		return
	}
	flushRequestQueue(OpenRequestQueue(dir), func(item QueuedRequest) (string, error) {
		id, err := remote.RequestWithID(item.Reason, item.Minutes, item.Device, item.User, item.Access, item.ClientRequestID)
		if err != nil {
			return "", err
		}
		MarkQueuedRequestSubmitted(dir, item.ClientRequestID, id)
		return id, nil
	})
}

func flushRequestQueue(queue *RequestQueue, submit func(QueuedRequest) (string, error)) {
	if queue == nil || submit == nil {
		return
	}
	mu := queue.lock()
	mu.Lock()
	pending, err := queue.pendingLocked()
	mu.Unlock()
	if err != nil {
		return
	}
	for _, item := range pending {
		if _, err := submit(item); err != nil {
			if client.PermanentReject(err) {
				_ = queue.Drop(item.ClientRequestID)
				continue
			}
			return
		}
		_ = queue.Drop(item.ClientRequestID)
	}
}
