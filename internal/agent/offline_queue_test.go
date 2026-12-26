package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"usbcontrol.dev/agent/internal/client"
	"usbcontrol.dev/agent/internal/policy"
)

func TestRequestQueuePersistsAtomicallyAndCaps(t *testing.T) {
	dir := t.TempDir()
	queue := OpenRequestQueue(dir)
	queue.maxItems = 3
	queue.maxBytes = 8 << 10
	for i := 0; i < 5; i++ {
		item := QueuedRequest{
			ClientRequestID: "req-" + string(rune('a'+i)),
			Reason:          "Need the lab drive",
			Minutes:         30,
			Access:          "write",
			Device:          policy.Device{VendorID: "0781", ProductID: "5581", Serial: "Q" + string(rune('1'+i)), Class: "storage", Name: "USB Mass Storage Device"},
			User:            policy.AccessUser{UPN: "lab@example.com", SID: "S-1-5-21-1"},
		}
		if err := queue.Enqueue(item); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := queue.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 3 {
		t.Fatalf("cap kept %d items", len(pending))
	}
	if pending[0].ClientRequestID != "req-c" || pending[2].ClientRequestID != "req-e" {
		t.Fatalf("queue order after cap: %#v", pending)
	}
	if _, err := os.Stat(filepath.Join(dir, "requests.jsonl.tmp")); !os.IsNotExist(err) {
		t.Fatal("atomic rewrite left a temp file")
	}
	reopened := OpenRequestQueue(dir)
	again, err := reopened.Pending()
	if err != nil || len(again) != 3 || again[0].Device.Serial != "Q3" {
		t.Fatalf("reload %+v %v", again, err)
	}
}

func TestRequestQueueFlushOnReconnectKeepsOrder(t *testing.T) {
	dir := t.TempDir()
	queue := OpenRequestQueue(dir)
	for _, serial := range []string{"A1", "A2", "A3"} {
		if err := queue.Enqueue(QueuedRequest{
			ClientRequestID: "id-" + serial, Reason: "Need USB", Minutes: 15, Access: "read",
			Device: policy.Device{VendorID: "046d", ProductID: "c52b", Serial: serial, Class: "hid"},
			User:   policy.AccessUser{UPN: "lab@example.com"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	var submitted []string
	failOnce := true
	flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
		if failOnce {
			failOnce = false
			return "", errOffline
		}
		submitted = append(submitted, item.Device.Serial)
		return "gr-" + item.Device.Serial, nil
	})
	pending, _ := queue.Pending()
	if len(pending) != 3 {
		t.Fatalf("failed flush dropped items: %d", len(pending))
	}
	flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
		submitted = append(submitted, item.Device.Serial)
		return "gr-" + item.Device.Serial, nil
	})
	if len(submitted) != 3 || submitted[0] != "A1" || submitted[2] != "A3" {
		t.Fatalf("flush order %v", submitted)
	}
	left, _ := queue.Pending()
	if len(left) != 0 {
		t.Fatalf("queue not empty after flush: %d", len(left))
	}
}

func TestRequestQueueConcurrentEnqueueAndFlush(t *testing.T) {
	dir := t.TempDir()
	queue := OpenRequestQueue(dir)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			_ = queue.Enqueue(QueuedRequest{
				ClientRequestID: "c-" + strconv.Itoa(i),
				Reason:          "Need USB", Minutes: 15, Access: "write",
				Device: policy.Device{VendorID: "0781", ProductID: "5581", Serial: "S", Class: "storage"},
			})
		}
	}()
	for i := 0; i < 20; i++ {
		flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
			return "gr-" + item.ClientRequestID, nil
		})
	}
	<-done
	flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
		return "gr-" + item.ClientRequestID, nil
	})
	left, err := queue.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("concurrent flush left %d items", len(left))
	}
}

func TestRequestQueueDropsPermanentRejectsAndContinues(t *testing.T) {
	dir := t.TempDir()
	queue := OpenRequestQueue(dir)
	for _, id := range []string{"ok-1", "bad-2", "ok-3"} {
		if err := queue.Enqueue(QueuedRequest{ClientRequestID: id, Reason: "Need USB", Minutes: 15, Device: policy.Device{Serial: id}}); err != nil {
			t.Fatal(err)
		}
	}
	var submitted []string
	flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
		submitted = append(submitted, item.ClientRequestID)
		if item.ClientRequestID == "bad-2" {
			return "", &client.HTTPError{Status: 400, Message: "Temporary access is turned off for this computer."}
		}
		return "gr-" + item.ClientRequestID, nil
	})
	if len(submitted) != 3 || submitted[0] != "ok-1" || submitted[2] != "ok-3" {
		t.Fatalf("flush stopped on poison pill: %v", submitted)
	}
	left, _ := queue.Pending()
	if len(left) != 0 {
		t.Fatalf("permanent reject stayed queued: %#v", left)
	}
}

func TestRequestQueueStopsOnTransientServerError(t *testing.T) {
	dir := t.TempDir()
	queue := OpenRequestQueue(dir)
	for _, id := range []string{"t-1", "t-2"} {
		if err := queue.Enqueue(QueuedRequest{ClientRequestID: id, Reason: "Need USB", Minutes: 15}); err != nil {
			t.Fatal(err)
		}
	}
	flushRequestQueue(queue, func(item QueuedRequest) (string, error) {
		return "", &client.HTTPError{Status: 503, Message: "unavailable"}
	})
	left, _ := queue.Pending()
	if len(left) != 2 {
		t.Fatalf("transient error dropped queued items: %d", len(left))
	}
}

func TestEventSpoolStillCapsAndFlushes(t *testing.T) {
	dir := t.TempDir()
	spool := OpenSpool(dir)
	spool.maxEvents = 2
	if _, err := spool.Append([]client.Event{{ClientEventID: "e1"}, {ClientEventID: "e2"}, {ClientEventID: "e3"}}); err != nil {
		t.Fatal(err)
	}
	pending, err := spool.Pending(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) == 0 {
		t.Fatal("event spool lost queued telemetry")
	}
}

var errOffline = errString("server unreachable")
