//go:build !windows

package ipc

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalSocketVerifiesThePeer(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	stop, err := Start(context.Background(), socket, func(peer Peer, _ Request) Response {
		if !peer.OK || peer.PID <= 0 {
			t.Errorf("peer %#v", peer)
		}
		return Response{OK: true, EndpointID: "ep", Hostname: "pc", Detail: "enrolled"}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	var resp Response
	var callErr error
	for time.Now().Before(deadline) {
		resp, callErr = Call(socket, Request{Op: "status"})
		if callErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if callErr != nil {
		t.Fatal(callErr)
	}
	if !resp.OK || resp.EndpointID != "ep" {
		t.Fatalf("%#v", resp)
	}
}
