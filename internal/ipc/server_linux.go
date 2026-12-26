//go:build !windows

package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func DefaultPath() string {
	if path := os.Getenv("USBC_IPC"); path != "" {
		return path
	}
	if os.Geteuid() == 0 {
		return "/run/usb-control/agent.sock"
	}
	return filepath.Join(os.TempDir(), "usb-control", "agent.sock")
}

func Start(ctx context.Context, path string, handler Handler) (func() error, error) {
	if path == "" {
		path = DefaultPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go serve(ln, handler)
	return func() error {
		cancel()
		return nil
	}, nil
}

func Call(path string, req Request) (Response, error) {
	if path == "" {
		path = DefaultPath()
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return Response{}, fmt.Errorf("the agent service is not running")
	}
	return exchange(conn, req)
}

func serve(ln net.Listener, handler Handler) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, handler)
	}
}

func handleConn(conn net.Conn, handler Handler) {
	defer conn.Close()
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "panic in ipc handler: %v\n%s\n", recovered, debug.Stack())
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	peer, err := peerFrom(conn)
	if err != nil {
		peer = Peer{}
	}
	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, maxIPCBytes)).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "The request was not valid."})
		return
	}
	_ = json.NewEncoder(conn).Encode(Dispatch(peer, req, handler))
}

func peerFrom(conn net.Conn) (Peer, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return Peer{}, fmt.Errorf("not a local socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if credErr != nil || cred == nil || cred.Pid <= 0 {
		return Peer{}, fmt.Errorf("peer credentials unavailable")
	}
	peer := Peer{OK: true, PID: int(cred.Pid), UID: int(cred.Uid), GID: int(cred.Gid)}
	if u, err := user.LookupId(strconv.Itoa(int(cred.Uid))); err == nil {
		peer.Name = u.Username
		peer.Logon = u.Username
		peer.UPN = u.Username
	}
	return peer, nil
}
