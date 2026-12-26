//go:build windows

package patch

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func restrictStagingDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return fmt.Errorf("staging ACL could not be built")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("staging ACL could not be read")
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("staging directory ACL could not be applied")
	}
	return nil
}
