//go:build windows

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"usbcontrol.dev/agent/internal/policy"
)

const (
	wtsCurrentServerHandle = 0
	wtsUserName            = 5
	wtsDomainName          = 7
	wtsConnectState        = 8
)

var (
	wtsapi32                        = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
	advapi32                        = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateLoggedOnUser     = advapi32.NewProc("ImpersonateLoggedOnUser")
	procRevertToSelf                = advapi32.NewProc("RevertToSelf")
)

func ReadSessions() []policy.AccessUser {
	if users := readWTSSessions(); len(users) > 0 {
		return users
	}
	return readQueryUserSessions()
}

func readWTSSessions() []policy.AccessUser {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(wtsCurrentServerHandle, 0, 1, &info, &count); err != nil || info == nil || count == 0 {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	rows := unsafe.Slice(info, count)
	sessions := make([]WindowsSession, 0, count)
	consoleID := windows.WTSGetActiveConsoleSessionId()
	for _, row := range rows {
		if row.SessionID == 0 {
			continue
		}
		session := WindowsSession{SessionID: row.SessionID, State: row.State}
		if state, ok := queryWTSUint32(row.SessionID, wtsConnectState); ok {
			session.State = state
		}
		session.UserName = queryWTSString(row.SessionID, wtsUserName)
		session.Domain = queryWTSString(row.SessionID, wtsDomainName)
		if session.UserName == "" {
			continue
		}
		session = enrichWindowsSession(session)
		if session.State != WTSActiveState && row.SessionID == consoleID && session.UserName != "" && session.State != WTSDisconnectedState {
			session.State = WTSActiveState
		}
		sessions = append(sessions, session)
	}
	return AccessUsersFromWindowsSessions(sessions)
}

func enrichWindowsSession(session WindowsSession) WindowsSession {
	logon := WindowsLogon(session.Domain, session.UserName)
	if token, ok := querySessionToken(session.SessionID); ok {
		defer token.Close()
		if user, err := token.GetTokenUser(); err == nil && user.User.Sid != nil {
			session.SID = user.User.Sid.String()
			if account, domain, _, err := user.User.Sid.LookupAccount(""); err == nil {
				if session.UserName == "" {
					session.UserName = account
				}
				if session.Domain == "" {
					session.Domain = domain
				}
			}
		}
		if upn := upnFromToken(token); upn != "" {
			session.UPN = upn
		}
	}
	if session.SID == "" {
		session.SID = lookupWindowsSID(logon, session.UserName)
	}
	if session.UPN == "" {
		session.UPN = translateWindowsUPN(logon)
	}
	if token, ok := querySessionToken(session.SessionID); ok {
		session.GroupIDs = groupsFromToken(token)
		token.Close()
	}
	return session
}

func groupsFromToken(token windows.Token) []string {
	groups, err := token.GetTokenGroups()
	if err != nil || groups == nil {
		return nil
	}
	out := make([]string, 0, groups.GroupCount)
	for _, item := range groups.AllGroups() {
		if item.Sid == nil {
			continue
		}
		if sid := strings.TrimSpace(item.Sid.String()); sid != "" {
			out = append(out, sid)
		}
	}
	return out
}

func querySessionToken(sessionID uint32) (windows.Token, bool) {
	var token windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &token); err != nil {
		return 0, false
	}
	return token, true
}

func upnFromToken(token windows.Token) string {
	if token == 0 {
		return ""
	}
	r1, _, _ := procImpersonateLoggedOnUser.Call(uintptr(token))
	if r1 == 0 {
		return ""
	}
	defer procRevertToSelf.Call()
	if upn := userNameEx(windows.NameUserPrincipal); upn != "" {
		return upn
	}
	return ""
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

func lookupWindowsSID(logon, user string) string {
	for _, account := range []string{logon, user} {
		account = strings.TrimSpace(account)
		if account == "" {
			continue
		}
		sid, _, _, err := windows.LookupSID("", account)
		if err == nil && sid != nil {
			return sid.String()
		}
	}
	return ""
}

func translateWindowsUPN(logon string) string {
	logon = strings.TrimSpace(logon)
	if logon == "" {
		return ""
	}
	upn, err := windows.TranslateAccountName(logon, windows.NameSamCompatible, windows.NameUserPrincipal, 256)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(upn)
}

func queryWTSString(sessionID uint32, class uintptr) string {
	var buffer *uint16
	var bytes uint32
	r1, _, _ := procWTSQuerySessionInformationW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		class,
		uintptr(unsafe.Pointer(&buffer)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if r1 == 0 || buffer == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buffer)))
	return strings.TrimSpace(windows.UTF16PtrToString(buffer))
}

func queryWTSUint32(sessionID uint32, class uintptr) (uint32, bool) {
	var buffer *uint16
	var bytes uint32
	r1, _, _ := procWTSQuerySessionInformationW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		class,
		uintptr(unsafe.Pointer(&buffer)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if r1 == 0 || buffer == nil || bytes < 4 {
		return 0, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buffer)))
	return *(*uint32)(unsafe.Pointer(buffer)), true
}

func readQueryUserSessions() []policy.AccessUser {
	cmd := exec.Command(queryUserPath(), "user")
	out, err := cmd.Output()
	if len(out) == 0 {
		return nil
	}
	if err != nil && len(ParseQueryUser(decodeConsoleOutput(out))) == 0 {
		return nil
	}
	users := ParseQueryUser(decodeConsoleOutput(out))
	for i := range users {
		if users[i].Locked {
			continue
		}
		users[i] = lookupWindowsIdentity(users[i])
	}
	return users
}

func queryUserPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	path := filepath.Join(root, "System32", "query.exe")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return "query"
}

func decodeConsoleOutput(raw []byte) string {
	if len(raw) >= 2 && raw[1] == 0 {
		u16 := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			u16 = append(u16, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func lookupWindowsIdentity(user policy.AccessUser) policy.AccessUser {
	user.Logon = user.Name
	if sid := lookupWindowsSID(user.Name, user.Name); sid != "" {
		user.SID = sid
		user.ObjectID = policy.ObjectIDFromEntraSID(user.SID)
	}
	if upn := translateWindowsUPN(user.Name); upn != "" {
		user.UPN = upn
	} else if user.UPN == "" {
		user.UPN = user.Name
	}
	return user
}
