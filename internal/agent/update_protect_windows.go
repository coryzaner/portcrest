//go:build windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func ensureProtectedUpdateTree(dataDir, stage string) error {
	if err := rejectReparseSegments(dataDir, stage); err != nil {
		return err
	}
	if _, err := os.Lstat(dataDir); err != nil {
		return fmt.Errorf("the protected data directory is unavailable: %w", err)
	}
	if err := lockAndVerifyProtectedPath(dataDir); err != nil {
		return err
	}
	updates := filepath.Join(dataDir, "updates")
	if err := mkdirProtected(updates); err != nil {
		return err
	}
	if err := mkdirProtected(stage); err != nil {
		return err
	}
	return verifyProtectedUpdateTree(dataDir, stage)
}

func verifyProtectedUpdateTree(dataDir, stage string) error {
	if err := rejectReparseSegments(dataDir, stage); err != nil {
		return err
	}
	for _, path := range []string{dataDir, filepath.Join(dataDir, "updates"), stage} {
		if err := verifyProtectedPath(path); err != nil {
			return err
		}
	}
	return nil
}

func mkdirProtected(path string) error {
	if err := rejectReparseIfPresent(path); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := rejectReparseIfPresent(path); err != nil {
		return err
	}
	return lockAndVerifyProtectedPath(path)
}

func lockAndVerifyProtectedPath(path string) error {
	if err := lockDownProtectedPath(path); err != nil {
		return err
	}
	return verifyProtectedPath(path)
}

func lockDownProtectedPath(path string) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, system, nil, nil, nil); err != nil {
		return fmt.Errorf("cannot set the update path owner: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("cannot lock down the update path: %w", err)
	}
	return nil
}

func verifyProtectedPath(path string) error {
	if err := rejectReparseIfPresent(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read security for %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("update path %s has no owner", path)
	}
	if !owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return fmt.Errorf("update path %s is not owned by SYSTEM or Administrators", path)
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("update path %s still inherits directory ACLs", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("update path %s has no restrictive DACL", path)
	}
	if dacl.AceCount == 0 {
		return fmt.Errorf("update path %s has an empty DACL", path)
	}
	seenSystem := false
	seenAdmin := false
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("update path %s has a non-allow ACE", path)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return fmt.Errorf("update path %s still has inherited ACEs", path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			seenSystem = true
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			seenAdmin = true
		default:
			return fmt.Errorf("update path %s grants access outside SYSTEM and Administrators", path)
		}
	}
	if !seenSystem || !seenAdmin {
		return fmt.Errorf("update path %s is missing SYSTEM or Administrators access", path)
	}
	return nil
}

func rejectUpdateReparse(path string) error {
	return rejectReparseIfPresent(path)
}

func rejectReparseSegments(root, leaf string) error {
	root = filepath.Clean(root)
	leaf = filepath.Clean(leaf)
	if err := rejectReparseIfPresent(root); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, leaf)
	if err != nil {
		return err
	}
	if rel == ".." || (len(rel) >= 3 && rel[:3] == ".."+string(os.PathSeparator)) {
		return fmt.Errorf("the update staging path escaped the protected data directory")
	}
	current := root
	if rel == "." {
		return nil
	}
	for _, part := range splitPath(rel) {
		current = filepath.Join(current, part)
		if err := rejectReparseIfPresent(current); err != nil {
			return err
		}
	}
	return nil
}

func rejectReparseIfPresent(path string) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return nil
		}
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("update path %s is a reparse point", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("update path %s is a symlink", path)
	}
	return nil
}
