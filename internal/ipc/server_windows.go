//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const pipeName = `\\.\pipe\usbcontrol-agent`

func DefaultPath() string {
	if path := os.Getenv("USBC_IPC"); path != "" {
		return path
	}
	return pipeName
}

func Start(ctx context.Context, path string, handler Handler) (func() error, error) {
	if path == "" {
		path = DefaultPath()
	}
	ctx, cancel := context.WithCancel(ctx)
	go servePipe(ctx, path, handler)
	return func() error {
		cancel()
		poke(path)
		return nil
	}, nil
}

func Call(path string, req Request) (Response, error) {
	if path == "" {
		path = DefaultPath()
	}
	conn, err := openPipe(path)
	if err != nil {
		return Response{}, fmt.Errorf("the agent service is not running")
	}
	return exchange(conn, req)
}

func servePipe(ctx context.Context, name string, handler Handler) {
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "panic in ipc server: %v\n%s\n", recovered, debug.Stack())
		}
	}()
	for ctx.Err() == nil {
		handle, err := createPipe(name)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		err = windows.ConnectNamedPipe(handle, nil)
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(handle)
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go handlePipe(handle, handler)
	}
}

func handlePipe(handle windows.Handle, handler Handler) {
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "panic in ipc handler: %v\n%s\n", recovered, debug.Stack())
		}
	}()
	file := os.NewFile(uintptr(handle), "usbcontrol-pipe")
	defer file.Close()
	var req Request
	if err := json.NewDecoder(io.LimitReader(file, maxIPCBytes)).Decode(&req); err != nil {
		_ = json.NewEncoder(file).Encode(Response{OK: false, Error: "The request was not valid."})
		return
	}
	peer, err := peerOf(handle)
	if err != nil {
		peer = Peer{}
	}
	_ = json.NewEncoder(file).Encode(Dispatch(peer, req, handler))
}

func createPipe(name string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;AU)(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return windows.CreateNamedPipe(
		path,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES,
		maxIPCBytes,
		maxIPCBytes,
		0,
		&sa,
	)
}

func peerOf(handle windows.Handle) (Peer, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(handle, &pid); err != nil || pid == 0 {
		return Peer{}, fmt.Errorf("caller process unavailable")
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Peer{}, err
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return Peer{}, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return Peer{}, fmt.Errorf("caller sid unavailable")
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return Peer{}, fmt.Errorf("caller sid unavailable")
	}
	peer := Peer{OK: true, PID: int(pid), SID: sid}
	if account, domain, _, lookupErr := user.User.Sid.LookupAccount(""); lookupErr == nil {
		peer.Name = account
		peer.Domain = domain
		peer.Logon = windowsLogon(domain, account)
	}
	if named := impersonatePipeUser(handle); named.UPN != "" || named.Name != "" {
		if named.Name != "" {
			peer.Name = named.Name
		}
		if named.Domain != "" {
			peer.Domain = named.Domain
		}
		if named.Logon != "" {
			peer.Logon = named.Logon
		}
		if named.UPN != "" {
			peer.UPN = named.UPN
		}
	}
	if peer.UPN == "" && peer.Logon != "" {
		if upn, transErr := windows.TranslateAccountName(peer.Logon, windows.NameSamCompatible, windows.NameUserPrincipal, 256); transErr == nil {
			peer.UPN = upn
		}
	}
	if peer.UPN == "" {
		peer.UPN = peer.Logon
	}
	return peer, nil
}

func windowsLogon(domain, user string) string {
	user = strings.TrimSpace(user)
	domain = strings.TrimSpace(domain)
	if user == "" {
		return ""
	}
	if strings.Contains(user, `\`) {
		return user
	}
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

func impersonatePipeUser(handle windows.Handle) Peer {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := impersonateNamedPipeClient(handle); err != nil {
		return Peer{}
	}
	defer revertToSelf()
	peer := Peer{}
	if sam := userNameEx(windows.NameSamCompatible); sam != "" {
		peer.Logon = sam
		if i := strings.LastIndex(sam, `\`); i >= 0 {
			peer.Domain = sam[:i]
			peer.Name = sam[i+1:]
		} else {
			peer.Name = sam
		}
	}
	peer.UPN = userNameEx(windows.NameUserPrincipal)
	return peer
}

func userNameEx(format uint32) string {
	n := uint32(0)
	_ = windows.GetUserNameEx(format, nil, &n)
	if n == 0 {
		n = 256
	}
	buf := make([]uint16, n)
	if err := windows.GetUserNameEx(format, &buf[0], &n); err != nil {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf))
}

var (
	advapi32                       = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")
	procRevertToSelf               = advapi32.NewProc("RevertToSelf")
)

func impersonateNamedPipeClient(handle windows.Handle) error {
	r1, _, err := procImpersonateNamedPipeClient.Call(uintptr(handle))
	if r1 == 0 {
		if err != nil {
			return err
		}
		return fmt.Errorf("could not impersonate the named-pipe caller")
	}
	return nil
}

func revertToSelf() {
	_, _, _ = procRevertToSelf.Call()
}

func openPipe(name string) (*os.File, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), name), nil
}

func poke(name string) {
	if conn, err := openPipe(name); err == nil {
		conn.Close()
	}
}
