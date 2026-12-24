package ipc

import "testing"

func TestAuthorizeRequiresARealCaller(t *testing.T) {
	if err := Authorize(Peer{}); err == nil {
		t.Fatal("empty peer was allowed")
	}
	if err := Authorize(Peer{OK: true, PID: 0, SID: "S-1-5-21-1"}); err == nil {
		t.Fatal("pid 0 was allowed")
	}
	if err := Authorize(Peer{OK: true, PID: 10, SID: "S-1-5-7"}); err == nil {
		t.Fatal("anonymous sid was allowed")
	}
	if err := Authorize(Peer{OK: true, PID: 10, SID: "s-1-0-0"}); err == nil {
		t.Fatal("null sid was allowed")
	}
	if err := Authorize(Peer{OK: true, PID: 10}); err != nil {
		t.Fatal(err)
	}
	if err := Authorize(Peer{OK: true, PID: 10, SID: "S-1-5-21-1"}); err != nil {
		t.Fatal(err)
	}
}

func TestDispatchDoesNotCallTheHandlerForABadPeer(t *testing.T) {
	called := false
	resp := Dispatch(Peer{}, Request{Op: "status"}, func(Peer, Request) Response {
		called = true
		return Response{OK: true, Detail: "secret-token"}
	})
	if called || resp.OK || resp.Detail != "" {
		t.Fatalf("called %v resp %#v", called, resp)
	}
}
